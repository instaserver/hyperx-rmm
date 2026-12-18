/* HX RMM DEVICE HUB 1.0: the device page as the one place for everything about a device.
 * Adds the Software, Patches, Security and Activity tabs to #device/NAME/…, read from the same APIs as the fleet pages:
 *   Software   GET /api/inventory/host?name=           (Vulnerability Intelligence inventory)
 *   Patches    GET /updates/command/patches/api/state  (Patch management; this device's row)
 *   Security   GET /api/vulnerabilities, /api/posture, /api/checks (this device's findings)
 *   Activity   GET /updates/api/audit?q=NAME           (Audit log records that name the device)
 * Summary tab: a Policy card from GET /api/policies (devices[HOST]); hidden when that route does not exist.
 * Read-only: every change is still made on its own page, which each tab links to. Data loads only while its tab is open. */
(()=>{'use strict';
const $=id=>document.getElementById(id);
const DEVICE=/^#device\/([A-Za-z0-9][A-Za-z0-9-]{0,63})\//;
const TABS=['software','patches','security','activity'];
const n=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
const add=(p,...c)=>{p.append(...c.filter(x=>x!==null&&x!==undefined&&x!==false));return p;};
const when=s=>Number.isFinite(s)&&s>0?new Date(s*1000).toLocaleString():'—';
const ago=s=>{if(!Number.isFinite(s)||s<=0)return '—';const d=Math.max(0,Date.now()/1000-s);return d<90?'just now':d<5400?Math.round(d/60)+' min ago':d<129600?Math.round(d/3600)+' h ago':Math.round(d/86400)+' days ago';};
const LEVEL={critical:'Critical',high:'High',medium:'Medium',low:'Low',warning:'Warning',healthy:'OK',unknown:'No data',info:'Information'};
const pill=(level,text)=>n('span','hdx-pill hdx-'+(['critical','high'].includes(level)?'bad':['warning','medium'].includes(level)?'warn':level==='healthy'||level==='pass'?'ok':'muted'),text||LEVEL[level]||level||'—');
const cache=new Map();let seq=0;
function host(){const m=DEVICE.exec(location.hash);return m?decodeURIComponent(m[1]):'';}
function active(){const b=document.querySelector('#device [data-hd-tab][aria-pressed="true"]');return b&&TABS.includes(b.dataset.hdTab)?b.dataset.hdTab:'';}
function panel(t){return $('hdx-'+t);}
async function getJSON(url,headers){const r=await fetch(url,{cache:'no-store',credentials:'same-origin',headers:headers||{},signal:AbortSignal.timeout(20000)});let d={};try{d=await r.json();}catch(e){}
 if(r.status===401){location.replace('/auth/');throw Error('Signed out');}
 if(!r.ok){const e=Error(d.error||'Unavailable ('+r.status+')');e.status=r.status;throw e;}return d;}
async function once(key,fn){const c=cache.get(key);if(c&&Date.now()-c.at<60000)return c.p;const p=fn();cache.set(key,{at:Date.now(),p});p.catch(()=>cache.delete(key));return p;}
function table(head,rows,empty){if(!rows.length)return n('p','hd-empty muted',empty||'Nothing to show.');const w=n('div','hd-table-wrap'),t=n('table','hd-table'),th=n('thead'),tr=n('tr');
 for(const h of head){const c=n('th','',h);c.scope='col';tr.append(c);}th.append(tr);const tb=n('tbody');
 for(const r of rows){const row=n('tr');for(const v of r){const td=n('td');if(v instanceof Node)td.append(v);else td.textContent=v===null||v===undefined||v===''?'—':String(v);row.append(td);}tb.append(row);}
 t.append(th,tb);w.append(t);return w;}
function card(title,sub,...body){const a=n('article','panel hd-panel');const h=n('div','hd-panel-head');const t=n('div');add(t,n('h2','',title),sub?n('p','',sub):null);h.append(t);a.append(h,...body.filter(Boolean));return a;}
function link(text,href){const a=n('a','button secondary hdx-link',text);a.href=href;return a;}
function note(text,cls){return n('p','hd-empty '+(cls||'muted'),text);}
function stat(label,value,level){const d=n('div','hdx-stat');if(level)d.dataset.level=level;add(d,n('span','',label),n('b','',value));return d;}

// ---------------------------------------------------------------- Software
async function software(name,box){
 let d;try{d=await once('sw:'+name,()=>getJSON('/api/inventory/host?name='+encodeURIComponent(name)));}
 catch(e){box.replaceChildren(card('Installed software',null,note(e.status===404?'No software inventory for this device yet. Agents send it after their patch scan (every 6 hours) once Vulnerability Intelligence is on.':e.message),link('Software inventory','#inventory')));return;}
 const pk=d.packages||[],win=d.kind==='windows';
 const f=n('input');f.type='search';f.placeholder='Filter software…';f.setAttribute('aria-label','Filter installed software');
 const slot=n('div');
 const draw=()=>{const q=f.value.trim().toLowerCase();const rows=pk.filter(p=>!q||(p.name||'').toLowerCase().includes(q)||(p.vendor||p.source||'').toLowerCase().includes(q));
  slot.replaceChildren(table(win?['Program','Version','Publisher','Architecture']:['Package','Version','Architecture','Source package'],rows.slice(0,1000).map(p=>win?[p.name,p.version,p.vendor,p.arch]:[p.name,p.version,p.arch,p.source&&p.source!==p.name?p.source:'']),q?'Nothing matches the filter.':'No software reported.'));
  if(rows.length>1000)slot.append(note('First 1,000 of '+rows.length.toLocaleString()+' shown. Narrow the filter to see the rest.'));};
 f.addEventListener('input',draw);
 const head=n('div','hdx-bar');add(head,f,link('Where else is it installed?','#inventory'));
 const box2=card('Installed software',(d.os_label?d.os_label+' · ':'')+pk.length.toLocaleString()+' item'+(pk.length===1?'':'s')+(d.received?' · reported '+ago(d.received):''),head,slot,
  win&&(d.hotfixes||[]).length?n('p','muted small','Installed updates: '+d.hotfixes.join(', ')):null);
 box.replaceChildren(box2);draw();}

// ---------------------------------------------------------------- Patches
async function patches(name,box){
 let S;try{S=await once('patch',()=>getJSON('/updates/command/patches/api/state',{'X-HX-Patch':'1'}));}
 catch(e){box.replaceChildren(card('Patches',null,note(e.message),link('Patch management','#patches')));return;}
 const h=(S.hosts||[]).find(x=>String(x.name).toUpperCase()===name.toUpperCase());
 const open=link('Open in Patch management','?host='+encodeURIComponent(name)+'#patches');
 if(!h){box.replaceChildren(card('Patches',null,note('Patch management has no record of this device yet.'),open));return;}
 const inv=h.inventory,rb=inv?inv.reboot_pending:h.legacy&&h.legacy.reboot;
 const stats=n('div','hdx-stats');
 add(stats,stat('Pending',inv?String(inv.total??inv.updates.length):h.legacy&&h.legacy.ok?String(h.legacy.pending):'—',inv&&inv.updates.length?'warning':null),
  stat('Security',inv?String(inv.security||0):'—',inv&&inv.security?'critical':null),stat('Approved',inv?String(inv.approved||0):'—'),
  stat('Restart',rb===true?'Required':rb===false?'Not needed':'—',rb===true?'warning':null),stat('Patch ring',h.ring||'Not managed'),
  stat('Last scan',inv?ago(inv.scanned):h.legacy?ago(h.legacy.sampled):'—'));
 const ups=new Map((S.updates||[]).map(u=>[u.id,u]));
 const rows=inv?(inv.updates||[]).map(id=>ups.get(id)).filter(Boolean).map(u=>[u.kb||'—',u.title,u.source?u.source:u.classification,
  u.approval==='approved'?pill('healthy','Approved'):u.approval==='declined'?pill('muted','Declined'):pill('warning','Needs review')]):[];
 const runs=(S.runs||[]).filter(r=>r.host===h.name).slice(0,5).map(r=>[when(r.created),r.kind==='reboot'?'Restart':'Install updates',RUN[r.state]||r.state]);
 box.replaceChildren(card('Patches','Windows Update, Linux packages and third-party applications reported by the agent',stats,
   table(['Update','Title','Classification','Approval'],rows,inv?'No pending updates.':h.capable?'Waiting for the first detailed scan.':'This agent reports no update list. Update the agent for approvals and installs.'),open),
  runs.length?card('Recent patch runs',null,table(['Queued','Run','State'],runs)):null);}

// ---------------------------------------------------------------- Security
const RUN={queued:'Queued',snapshot:'Taking snapshot',sending:'Sending to agent',installing:'Installing',rebooting:'Restarting',succeeded:'Succeeded',partial:'Partly failed',failed:'Failed',interrupted:'Interrupted',timed_out:'Timed out',canceled:'Canceled',expired:'Expired',skipped:'Skipped'};
const POSTURE=[['antivirus','Antivirus'],['firewall','Firewall'],['encryption','Disk encryption'],['secure_boot','Secure Boot'],['admins','Administrators'],['updates','Automatic updates']];
async function security(name,box){
 const up=name.toUpperCase(),same=x=>String(x||'').toUpperCase()===up;
 const [V,P,C]=await Promise.allSettled([once('vuln',()=>getJSON('/api/vulnerabilities')),once('posture',()=>getJSON('/api/posture')),once('checks',()=>getJSON('/api/checks'))]);
 const out=[];
 // Vulnerabilities
 if(V.status==='rejected')out.push(card('Vulnerabilities',null,note(V.reason.message)));
 else if(!V.value.enabled||V.value.waiting)out.push(card('Vulnerabilities',null,note(V.value.waiting?'Waiting for the first vulnerability check.':'Vulnerability Intelligence is off. Turn it on under Integrations › Vulnerability feeds.'),link('Vulnerability feeds','#int-vuln')));
 else if((cv=>!cv||!/^(OSV|MSRC|Synology advisories:) /.test(cv[1]))(Object.entries(V.value.coverage||{}).find(([k])=>same(k)))){
  // Not checked is not the same as safe: say why instead of showing zero CVEs.
  const cv=Object.entries(V.value.coverage||{}).find(([k])=>same(k));
  out.push(card('Vulnerabilities',null,note('Not checked: '+(cv?cv[1]:'no software inventory from this device yet')+'. Zero findings here does not mean the device is safe.'),link('Open Vulnerabilities','#vulnerabilities')));}
 else{const rank={critical:0,high:1,medium:2,low:3};
  const mine=(V.value.cves||[]).filter(c=>(c.hosts||[]).some(h=>same(h.host)&&!h.accepted)).sort((a,b)=>((b.kev||b.exploited)?1:0)-((a.kev||a.exploited)?1:0)||(rank[a.level]??9)-(rank[b.level]??9));
  const kev=mine.filter(c=>c.kev||c.exploited).length,fix=mine.filter(c=>!c.no_fix).length;
  const all=Object.entries(V.value.hosts||{}).filter(([,p])=>p&&Number.isFinite(p.score)).sort((a,b)=>b[1].score-a[1].score),at=all.findIndex(([k])=>same(k)),me=at>=0?all[at][1]:null;
  const RT={critical:'critical',high:'warning'};
  const stats=add(n('div','hdx-stats'),stat('Risk score',me?me.score+' / 100':'0',me?RT[me.risk]||null:'healthy'),stat('Risk rank',me?'#'+(at+1)+' of '+all.length:'Not at risk'),stat('Open CVEs',String(mine.length),mine.length?'warning':'healthy'),stat('Known exploited',String(kev),kev?'critical':null),stat('Fix available',String(fix)),stat('Checked',ago(V.value.sampled)));
  out.push(card('Vulnerabilities','Open findings on this device, known exploited first',stats,
   table(['CVE','Level','Package','Fix'],mine.slice(0,100).map(c=>[c.cve,add(n('span'),pill(c.level),c.kev||c.exploited?pill('critical','Known exploited'):null),c.package,c.no_fix?'No fix yet':(c.fix&&c.fix.text)||'Update available']),'No open vulnerabilities on this device.'),
   mine.length>100?note('First 100 of '+mine.length+' shown.'):null,link('Open Vulnerabilities','#vulnerabilities')));}
 // Posture
 if(P.status==='fulfilled'){const h=(P.value.hosts||[]).find(x=>same(x.name));
  out.push(card('Security posture','Antivirus, firewall, encryption, Secure Boot, administrators and automatic updates, as the agent reports them',
   h&&h.checks?table(['Check','State','Detail'],POSTURE.filter(([k])=>h.checks[k]&&h.checks[k].level!=='na').map(([k,l])=>[l,pill(h.checks[k].level),h.checks[k].text])):note('No posture report from this device yet.'),
   link('Security posture','#posture')));}
 // Configuration checks
 if(C.status==='fulfilled'){const D=C.value,h=(D.hosts||[]).find(x=>same(x.name)),by=Object.fromEntries((D.checks||[]).map(c=>[c.id,c]));
  const fails=h&&h.checks?Object.entries(h.checks).filter(([,r])=>r.result==='fail'||r.result==='unknown').sort((a,b)=>a[1].result==='fail'?-1:1).map(([id,r])=>[(by[id]&&by[id].title)||id,r.result==='fail'?pill('critical','Fail'):pill('unknown','Unknown'),r.detail||r.text||'']):[];
  out.push(card('Configuration checks',h&&h.state!=='waiting'?'Score '+(h.score!=null?h.score+'%':'—')+' · '+(h.passed??0)+' passed · '+(h.failed??0)+' failed':null,
   h?table(['Check','Result','Detail'],fails,h.state==='waiting'?'Waiting for the agent.':'Every check passes.'):note('No configuration check report from this device yet.'),link('Configuration checks','#checks')));}
 box.replaceChildren(...out);}

// ---------------------------------------------------------------- Activity
async function activity(name,box){
 let d;try{d=await once('act:'+name,()=>getJSON('/updates/api/audit?'+new URLSearchParams({q:name,limit:'100',since:String(Date.now()-90*86400000)}),{'X-HX-Update':'1'}));}
 catch(e){box.replaceChildren(card('Activity',null,note(e.message),link('Audit log','#audit')));return;}
 const ev=(d.events||[]).filter(r=>[r.target,JSON.stringify(r.detail||{})].some(s=>new RegExp('(^|[^A-Za-z0-9-])'+name.replace(/-/g,'\\-')+'($|[^A-Za-z0-9-])','i').test(String(s||''))));
 box.replaceChildren(card('Activity','Administrator actions, scripts, patch runs and remote sessions that name this device · last 90 days',
  table(['When','Who','Service','Action','Result'],ev.slice(0,100).map(r=>[new Date(r.ts).toLocaleString(),r.actor,r.service,r.action+(r.target&&String(r.target).toUpperCase()!==name.toUpperCase()?' · '+r.target:''),r.result==='ok'?pill('healthy','OK'):pill('warning',r.result)]),'No recorded activity for this device in the last 90 days.'),
  link('Audit log','#audit')));}

// ---------------------------------------------------------------- Policy (Summary tab; needs the Policies backend)
async function policy(){const box=$('hdx-policy'),name=host();if(!box)return;if(!name){box.hidden=true;return;}
 let S;try{S=await once('pol',()=>getJSON('/api/policies'));}catch(e){box.hidden=true;return;}
 const devs=S.devices||{},key=Object.keys(devs).find(k=>k.toUpperCase()===name.toUpperCase()),d=key&&devs[key];
 const pname=id=>((S.policies||[]).find(p=>p.id===id)||{}).name||String(id),chan=k=>((S.channels||[]).find(c=>c.key===k)||{}).label||k;if(!d){box.hidden=true;return;}
 const wins=new Map((S.windows||[]).map(w=>[w.id,w])),open=(d.maintenance||[]).map(id=>wins.get(id)).filter(Boolean);
 const mons=Object.entries(d.monitors||{}).filter(([,m])=>m&&m.policy!=null);const cat=S.monitors||{};
 const label=k=>{const c=Array.isArray(cat)?cat.find(x=>x.key===k):cat[k];return (c&&c.label)||k;};
 const lv={all:'Every device',client:'Client',site:'Site',group:'Group'};
 const a=card('Policy',(d.policies||[]).length?'Policies that apply to this device':'No policy applies to this device: the server-wide thresholds are used',
  (d.policies||[]).length?table(['Policy','Applies through'],d.policies.map(p=>[p.name,(lv[p.level]||p.level)+(p.via?' · '+p.via:'')])):null,
  open.length?n('p','hdx-maint','In a maintenance window now: '+open.map(w=>w.name+(w.ends?' until '+when(w.ends):'')).join(', ')):null,
  add(n('div','hdx-stats'),stat('Patch ring',d.ring&&d.ring.value?d.ring.value:'Not set'),stat('Thresholds changed by policy',String(mons.length)),stat('Alerts go to',d.routing&&d.routing.channels?d.routing.channels.map(chan).join(', ')||'No channel':'Default channels')),
  mons.length?table(['Monitor','Severity','Value','Policy'],mons.map(([k,m])=>[label(k),m.severity,m.value??'—',pname(m.policy)])):null,
  link('Policies','#policies'));
 box.hidden=false;box.replaceChildren(a);}
const LOAD={software,patches,security,activity};
async function refresh(force){const t=active(),name=host();if(!t||!name)return;const box=panel(t);if(!box)return;
 if(force)cache.clear();const my=++seq;if(box.dataset.for!==name+'/'+t){box.dataset.for=name+'/'+t;box.replaceChildren(note('Loading…'));}
 try{const tmp=n('div');await LOAD[t](name,tmp);if(my===seq&&host()===name&&active()===t)box.replaceChildren(...tmp.childNodes);}
 catch(e){if(my===seq)box.replaceChildren(note(e.message,'hd-bad'));}}
document.addEventListener('click',e=>{if(e.target.closest('#device [data-hd-tab]'))setTimeout(()=>refresh(false),0);if(e.target.closest('#hd-refresh'))setTimeout(()=>{refresh(true);policy();},0);});
window.addEventListener('hashchange',()=>setTimeout(()=>{refresh(false);policy();},0));
setInterval(()=>{if(!document.hidden&&active())refresh(false);},60000);
setTimeout(()=>{refresh(false);policy();},0);
})();
