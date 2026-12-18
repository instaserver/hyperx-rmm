/* HyperX RMM Vulnerability Intelligence 1.1 and Software inventory 1.0. Every value is rendered as text (CSP: no
   inline script). Nothing on these pages changes a device: fixes are approved in Patch management. The only thing
   saved from here is an accepted risk (who, why, until when), through the Integrations service. */
(()=>{'use strict';const $=id=>document.getElementById(id);if(!$('vulnerabilities')||!$('inventory'))return;
const n=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
const add=(p,...c)=>{p.append(...c.filter(x=>x!==null&&x!==undefined));return p;};
const when=t=>Number.isFinite(t)?new Date(t*1000).toLocaleString([], {year:'numeric',month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}):'—';
const day=t=>Number.isFinite(t)?new Date(t*1000).toLocaleDateString([], {year:'numeric',month:'short',day:'numeric'}):'—';
const LEVELS=['critical','high','medium','low','none'];const TONE={critical:'critical',high:'warning',medium:'unknown',low:'healthy',none:'healthy'};
function pill(level,text){const s=n('span','vx-pill vx-'+(LEVELS.includes(level)?level:'none'),text||level);return s;}
function kpi(label,value,detail,level){const c=n('article','card kpi');if(level)c.dataset.level=level;const v=n('div','value',value);if(level)v.style.color='var(--tone)';return add(c,n('div','label',label),v,n('div','detail',detail));}
function table(head,rows,cls){const w=n('div','tablewrap'),t=n('table',cls||''),h=n('thead'),tr=n('tr');for(const x of head)tr.append(n('th','',x));h.append(tr);const b=n('tbody');
 for(const r of rows){const x=n('tr');for(const c of r){const td=n('td');if(c instanceof Node)td.append(c);else td.textContent=c===null||c===undefined||c===''?'—':String(c);x.append(td);}b.append(x);}t.append(h,b);w.append(t);return w;}
function copyButton(text,label){const b=n('button','button secondary vx-copy',label||'Copy');b.type='button';b.addEventListener('click',()=>{navigator.clipboard?.writeText(text).then(()=>{b.textContent='Copied';setTimeout(()=>b.textContent=label||'Copy',1500);},()=>{b.textContent='Select and copy by hand';});});return b;}
function csv(name,rows){const q=v=>{let s=String(v??'');if(/^[=+\-@\t\r]/.test(s))s="'"+s;return /[",\n]/.test(s)?'"'+s.replace(/"/g,'""')+'"':s;};const blob=new Blob([rows.map(r=>r.map(q).join(',')).join('\n')+'\n'],{type:'text/csv'});
 const a=n('a');a.href=URL.createObjectURL(blob);a.download=name;document.body.append(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},1000);}
async function getJSON(url){const r=await fetch(url,{cache:'no-store',credentials:'same-origin',signal:AbortSignal.timeout(20000)});let d={};try{d=await r.json();}catch(e){}if(!r.ok)throw Error(d.error||('HTTP '+r.status));return d;}
async function postVuln(route,body){const r=await fetch('/updates/command/integrations/api/vuln/'+route,{method:'POST',cache:'no-store',credentials:'same-origin',
 headers:{'Content-Type':'application/json','X-HX-Integrations':'1'},body:JSON.stringify(body),signal:AbortSignal.timeout(20000)});let d={};try{d=await r.json();}catch(e){}
 if(!r.ok)throw Error(d.error||(r.status===403?'Only a HyperX RMM administrator can accept a risk.':'HTTP '+r.status));return d;}
const untilText=t=>t?(t<Date.now()/1000?'overdue since '+day(t):'by '+day(t)):'';
const patchLink=host=>{const a=n('a','button secondary vx-copy','Patch');a.href='?host='+encodeURIComponent(host)+'#patches';a.title='Open '+host+' in Patch management';return a;};
const safeUrl=u=>typeof u==='string'&&/^https:\/\//.test(u)?u:null;

// ------------------------------------------------------------------------------------------- Vulnerabilities
let V=null,vBusy=false,shown=150;
function vState(){const s=$('vx-state');if(!V){s.textContent='Waiting for the collector';s.className='tag';return;}
 if(V.waiting){s.textContent='Waiting for the first run';s.className='tag';return;}
 if(!V.enabled){s.textContent='Off';s.className='tag';return;}
 const bad=Object.values(V.feeds||{}).filter(f=>!f.ok).length,stale=Object.values(V.feeds||{}).filter(f=>f.stale).length;s.textContent=(stale?stale+' feed'+(stale>1?'s':'')+' out of date · ':bad?bad+' feed'+(bad>1?'s':'')+' failed · ':'')+'Checked '+when(V.sampled)+(V.offline?(V.bundle?' · offline, bundle of '+day(V.bundle.created):' · offline, no bundle imported'):'');s.className='tag'+(bad?' vx-tag-warn':'');}
function vOff(){const box=$('vx-body');box.replaceChildren();const c=n('div','panel vx-off');
 add(c,n('h2','',V&&V.waiting?'Waiting for the first run':'Vulnerability Intelligence is off'),
  n('p','',V&&V.waiting?'The collector runs every 15 minutes. Software inventory arrives from each agent after its next patch scan (every 6 hours).':'Turn it on under Integrations > Vulnerability feeds. HyperX RMM then downloads public vulnerability feeds (OSV.dev, Microsoft, CISA KEV, FIRST EPSS) and compares them with the software your agents report. Device names and package lists never leave this server.'));
 const a=n('a','button','Open Vulnerability feeds');a.href='#int-vuln';c.append(a);box.append(c);}
function statusOk(c,st){return st==='all'||(st==='open'&&!c.accepted)||(st==='overdue'&&c.overdue)||(st==='accepted'&&c.hosts.some(h=>h.accepted));}
function filtered(){const q=$('vx-search').value.trim().toLowerCase(),lv=$('vx-level').value,fx=$('vx-fix').value,host=$('vx-host').value,kev=$('vx-kev').checked,st=$('vx-status').value;
 return (V.cves||[]).filter(c=>statusOk(c,st)&&(lv==='all'||c.level===lv||(lv==='high+'&&(c.level==='critical'||c.level==='high')))&&(fx==='all'||(fx==='fix')===!c.no_fix)&&(!kev||c.kev||c.exploited)&&(!host||c.hosts.some(h=>h.host===host))
  &&(!q||c.cve.toLowerCase().includes(q)||(c.package||'').toLowerCase().includes(q)||(c.summary||'').toLowerCase().includes(q)||c.hosts.some(h=>h.host.toLowerCase().includes(q))));}
function cveCard(c){const d=n('details','vx-cve');d.dataset.level=TONE[c.level]||'unknown';const s=n('summary','vx-row');
 const name=n('span','vx-id',c.cve);const tags=n('span','vx-tags');tags.append(pill(c.level,c.level));if(c.kev||c.exploited)tags.append(n('span','vx-pill vx-kev','Known exploited'));if(c.no_fix)tags.append(n('span','vx-pill vx-nofix','No fix yet'));
 if(c.overdue)tags.append(n('span','vx-pill vx-overdue','Overdue'));if(c.accepted)tags.append(n('span','vx-pill vx-accepted','Risk accepted'));else if(c.hosts.some(h=>h.accepted))tags.append(n('span','vx-pill vx-accepted','Partly accepted'));
 if(c.hosts.every(h=>h.exposure&&h.exposure.state==='mitigated'))tags.append(n('span','vx-pill vx-ok-pill','Mitigated'));else if(c.hosts.some(h=>h.exposure&&h.exposure.state==='exposed'))tags.append(n('span','vx-pill vx-overdue','Exposed'));
 add(s,name,tags,n('span','vx-pkg',c.package),n('span','vx-count',c.hosts.length+' device'+(c.hosts.length>1?'s':'')),n('span','vx-why muted',(c.why||[]).join(' · ')));d.append(s);
 d.addEventListener('toggle',()=>{if(!d.open||d.dataset.filled)return;d.dataset.filled='1';const body=n('div','vx-detail');
  if(c.summary)body.append(n('p','',c.summary));
  const facts=n('div','vx-facts');const fact=(k,v)=>{if(v!==null&&v!==undefined&&v!=='')facts.append(add(n('div'),n('span','muted',k+' '),n('b','',v)));};
  fact('CVSS',c.cvss!=null?c.cvss.toFixed(1):'');fact('EPSS',c.epss!=null?(c.epss*100).toFixed(1)+'% (percentile '+Math.round((c.epss_percentile||0)*100)+')':'');fact('Published',c.published);fact('First seen here',day(c.first_seen));if(c.due)fact('Fix',untilText(c.due));
  if(c.kev){fact('CISA KEV added',c.kev.added);fact('CISA due date',c.kev.due);if(c.kev.ransomware)fact('Ransomware','Known use');}
  body.append(facts);if(c.kev&&c.kev.action)body.append(n('p','vx-note','CISA required action: '+c.kev.action));
  const fix=n('div','vx-fix');add(fix,n('h4','','Proposed fix'),n('p','',c.fix.text));
  if(c.fix.command){const pre=n('pre','vx-code',c.fix.command);add(fix,pre);}
  if(c.hosts.some(h=>!h.image&&h.kind!=='nas')){const go=n('a','button','Review updates in Patch management');go.href='?view=updates&approval=unreviewed#patches';fix.append(go);}
  if(c.fix.url&&safeUrl(c.fix.url)){const kb=n('a','button secondary','Update catalog');kb.href=c.fix.url;kb.target='_blank';kb.rel='noopener noreferrer';fix.append(kb);}
  fix.append(n('p','muted small',c.hosts.every(h=>h.image||h.kind==='nas')?'Nothing runs automatically. HyperX RMM does not pull images, recreate containers or update DSM: do it when it suits you, and the next check closes the finding.':'Nothing runs automatically. Review the fix, then approve it in Patch management (a Proxmox snapshot is taken first when that integration is connected).'));body.append(fix);
  body.append(n('h4','','Affected devices'),table(['Device','Package','Installed','Fixed in','Exposure','Fix by','Actions'],c.hosts.map(h=>{let dev;if(h.kind==='nas'){dev=n('span','',h.host);}else{dev=n('a','',h.host);dev.href='#device/'+encodeURIComponent(h.host)+'/agents';}
   const acts=n('span','vx-acts');if(!h.accepted&&!h.image&&h.kind!=='nas')acts.append(patchLink(h.host));if(h.fix&&h.fix.command)acts.append(copyButton(h.fix.command,'Copy command'));
   if(h.fix&&h.fix.kind==='nas'&&safeUrl(h.fix.url)){const a=n('a','button secondary vx-copy','Advisory');a.href=h.fix.url;a.target='_blank';a.rel='noopener noreferrer';acts.append(a);}
   acts.append(h.accepted&&h.accepted.host===h.host?removeButton(c.cve,h.host):h.accepted?'':acceptButton(c,h.host));
   const due=h.accepted?n('span','vx-accepted-text','Accepted until '+day(h.accepted.until)):h.due?n('span',h.overdue?'vx-overdue-text':'',untilText(h.due).replace(/^by /,'')):'No target (no fix yet)';
   const what=h.image?add(n('span'),n('span','',h.package),n('br'),n('span','muted small','Containers: '+h.image.containers.map(x=>x.name+(x.state==='running'?'':' ('+x.state+')')).join(', '))):(h.binaries&&h.binaries.length?h.binaries.join(', '):h.package);
   return [add(n('span'),dev,h.kind==='nas'?n('span','vx-pill vx-prot','NAS'):null,h.image?n('span','vx-pill vx-prot','Image'):null,h.protected?n('span','vx-pill vx-prot','Protected'):null),what,h.installed,h.fixed||'No fix yet',exposureCell(h),due,acts];})));
  const all=c.hosts.find(h=>h.accepted&&h.accepted.host==='');
  const risk=n('div','vx-risk');if(all)add(risk,n('p','',`Risk accepted on every device until ${day(all.accepted.until)} by ${all.accepted.by}: “${all.accepted.reason}”`),removeButton(c.cve,''));
  else if(c.hosts.length>1)add(risk,n('p','muted small','Not patching this yet? Record why, and until when, so it stops counting as open and stops alerting.'),acceptButton(c,''));
  body.append(risk);
  const refs=(c.refs||[]).map(safeUrl).filter(Boolean);if(refs.length){const ul=n('ul','vx-refs');for(const r of refs){const li=n('li'),a=n('a','',r);a.href=r;a.target='_blank';a.rel='noopener noreferrer';li.append(a);ul.append(li);}body.append(n('h4','','References'),ul);}
  d.append(body);});return d;}
// Accepted risk: who, why and until when. The finding stays listed and comes back when the date passes.
function acceptButton(c,host){const b=n('button','button secondary vx-copy',host?'Accept risk':'Accept risk on every device');b.type='button';b.dataset.hxChange='';
 b.addEventListener('click',()=>{const f=n('form','vx-accept');const why=n('input');why.required=true;why.maxLength=300;why.minLength=3;why.placeholder='Why, for example: service not exposed, fix scheduled in the next window';
  const days=n('select');for(const [v,t] of [[30,'30 days'],[90,'90 days'],[180,'180 days'],[365,'1 year']]){const o=n('option','',t);o.value=v;days.append(o);}
  const ok=n('button','button','Accept');ok.type='submit';const no=n('button','button secondary','Cancel');no.type='button';const out=n('span','muted small');
  add(f,n('strong','',c.cve+' on '+(host||'every device')),why,days,ok,no,out);no.addEventListener('click',()=>{f.remove();b.disabled=false;});
  f.addEventListener('submit',async ev=>{ev.preventDefault();ok.disabled=true;out.textContent='Saving…';
   try{await postVuln('accept',{cve:c.cve,host,reason:why.value,days:+days.value});out.textContent='Saved. The page updates after the next check (a few seconds to a minute).';setTimeout(vRefresh,4000);}
   catch(e){out.textContent=e.message;ok.disabled=false;}});
  const slot=b.closest('.vx-detail')?.querySelector('.vx-risk');if(slot){slot.parentNode.querySelector(':scope>.vx-accept')?.remove();for(const x of slot.parentNode.querySelectorAll('button[disabled]'))x.disabled=false;}if(slot){slot.before(f);b.disabled=true;}else b.after(f);why.focus();});return b;}
function removeButton(cve,host){const b=n('button','button secondary vx-copy','Remove acceptance');b.type='button';b.dataset.hxChange='';
 b.addEventListener('click',async()=>{b.disabled=true;try{await postVuln('unaccept',{cve,host});b.textContent='Removed';setTimeout(vRefresh,4000);}catch(e){b.textContent=e.message;}});return b;}
function vRefresh(){vBusy=false;vPoll();setTimeout(vPoll,20000);}
const EXPOSURE={exposed:['vx-overdue','Exposed'],mitigated:['vx-ok-pill','Mitigated'],not_exposed:['vx-low','Not exposed now'],unknown:['vx-none','Unknown']};
function exposureCell(h){const e=h.exposure;if(!e)return h.confidence;const [cls,label]=EXPOSURE[e.state]||EXPOSURE.unknown;const s=n('span','vx-exp');s.title=e.text;add(s,n('span','vx-pill '+cls,label),n('span','muted small',e.text));return s;}
function vRender(){vState();const box=$('vx-body');if(!V||V.waiting||!V.enabled){vOff();return;}
 if(!box.querySelector('#vx-list')){box.replaceChildren(...$('vx-template').content.cloneNode(true).children);bindControls();}
 const s=V.summary||{};$('vx-kpis').replaceChildren(kpi('Critical, fix available',s.fixable_critical??0,'Patch these first',s.fixable_critical?'critical':'healthy'),kpi('High, fix available',s.fixable_high??0,'Fixed packages or updates exist',s.fixable_high?'warning':'healthy'),
  kpi('Known exploited',s.kev??0,'CISA KEV or Microsoft',s.kev?'critical':'healthy'),kpi('Devices affected',s.hosts_affected??0,(s.hosts_high_risk?s.hosts_high_risk+' at high risk, ':'')+(s.cves??0)+' CVEs, '+(s.findings??0)+' findings',s.hosts_high_risk?'warning':null),
  kpi('Overdue',s.overdue??0,'Past the fix-by target'+(V.settings&&V.settings.sla?' ('+V.settings.sla.critical+' days for critical)':''),s.overdue?'critical':'healthy'),
  kpi('Waiting for a vendor fix',s.no_fix??0,'Listed, alerts only if exploited'),kpi('Accepted risk',s.accepted??0,'Findings an administrator accepted until a date'),kpi('Resolved in 30 days',s.resolved_30d??0,s.mttr_days!=null?'Mean time to fix '+s.mttr_days+' days':'Closed by the next inventory scan'));
 const feeds=$('vx-feeds');feeds.replaceChildren();for(const [k,f] of Object.entries(V.feeds||{})){const p=n('span','vx-pill '+(f.ok?'vx-ok':'vx-bad'),k+(f.ok?'':f.stale?' not updated for a day':' failed')+(f.error?': '+f.error:''));p.title=f.last_ok?'Last good read '+when(f.last_ok):'Never read';feeds.append(p);}
 const hosts=new Set();for(const c of V.cves||[])for(const h of c.hosts)hosts.add(h.host);const sel=$('vx-host'),cur=sel.value;sel.replaceChildren(add(n('option','','All devices'),));sel.firstChild.value='';
 for(const h of [...hosts].sort()){const o=n('option','',h);o.value=h;sel.append(o);}sel.value=hosts.has(cur)?cur:'';
 risk();list();const cov=Object.entries(V.coverage||{}).filter(([,v])=>!/^(OSV|MSRC|Synology advisories:) /.test(v));
 const im=V.containers||[];$('vx-images-head').hidden=$('vx-images').hidden=!V.containers;
 $('vx-images').replaceChildren(im.length?table(['Docker host','Image','Containers','Operating system','Vulnerabilities','Checked'],im.map(r=>[r.host,r.image,r.containers.join(', ')+(r.running?' ('+r.running+' running)':''),r.os,r.checked?r.cves:'—',r.checked?'Yes':(r.reason||'No')])):n('p','muted','No containers on the Docker hosts yet. Images are read through the Script Library every 6 hours.'));
 const nas=V.nas||[];$('vx-nas-head').hidden=$('vx-nas').hidden=!V.nas;
 $('vx-nas').replaceChildren(nas.length?table(['NAS','Model','DSM version','Vulnerabilities'],nas.map(r=>[r.name,r.model,r.firmware||'Not read yet',r.cves])):n('p','muted','No NAS under Integrations > Synology.'));$('vx-coverage').replaceChildren(cov.length?table(['Device','Not checked because'],cov.sort()):n('p','muted','Every device with a software inventory is checked.'));
 $('vx-resolved').replaceChildren((V.resolved||[]).length?table(['Device','CVE','Package','First seen','Resolved'],V.resolved.map(r=>[r.host,r.cve,r.package,day(r.first_seen),when(r.resolved_at)])):n('p','muted','No findings resolved in the last 30 days.'));
 const ex=(V.exceptions||[]).map(e=>[e.cve,e.host||'Every device',e.reason,e.by,day(e.until),removeButton(e.cve,e.host)]).concat((V.exceptions_expired||[]).map(e=>[e.cve,e.host||'Every device',e.reason,e.by,'Ended '+day(e.until),'']));
 $('vx-exceptions').replaceChildren(ex.length?table(['CVE','Device','Reason','Accepted by','Until',''],ex):n('p','muted','No accepted risks. Use Accept risk on a vulnerability to record why it is not fixed yet.'));
 $('vx-attrib').replaceChildren(...(V.attribution||[]).map(t=>n('p','',t)));}
// Devices ranked by risk score (computed by the collector from each device's open findings).
let riskAll=false;
function ranked(){return Object.entries(V.hosts||{}).filter(([,p])=>p&&Number.isFinite(p.score)).map(([host,p])=>Object.assign({host},p)).sort((a,b)=>b.score-a.score||b.kev-a.kev||b.critical-a.critical||a.host.localeCompare(b.host));}
function meter(p){const m=n('span','vx-meter');m.title='Risk score '+p.score+' of 100';const bar=n('span','vx-meter-bar');const fill=n('i','vx-'+p.risk);fill.style.width=Math.max(4,p.score)+'%';bar.append(fill);return add(m,n('b','',p.score),bar,pill(p.risk));}
function focusHost(host){$('vx-host').value=host;$('vx-level').value='all';$('vx-status').value='open';$('vx-fix').value='all';$('vx-kev').checked=false;$('vx-search').value='';shown=150;list();$('vx-list').scrollIntoView({behavior:'smooth',block:'start'});}
function risk(){const box=$('vx-risk'),rows=ranked();if(!rows.length){box.replaceChildren(n('p','muted','No device has open findings.'));return;}
 const show=riskAll?rows:rows.slice(0,10);
 const t=table(['#','Device','Risk','Why','Critical','High','Known exploited','Overdue','Fix available',''],show.map((p,i)=>{let dev;if(p.kind==='nas'){dev=n('span','',p.host);}else{dev=n('a','',p.host);dev.href='#device/'+encodeURIComponent(p.host)+'/agents';}
  const b=n('button','button secondary vx-copy','Show findings');b.type='button';b.addEventListener('click',()=>focusHost(p.host));
  return [String(i+1),dev,meter(p),n('span','vx-why muted',(p.why||[]).join(' · ')),p.critical,p.high,p.kev,p.overdue,p.fixable+' of '+p.open,b];}),'vx-risktable');
 box.replaceChildren(t);if(rows.length>10){const m=n('button','button secondary vx-copy',riskAll?'Show the top 10':'Show all '+rows.length+' devices');m.type='button';m.addEventListener('click',()=>{riskAll=!riskAll;risk();});box.append(m);}
 $('vx-risk-csv')?.remove();const c=n('button','button secondary vx-copy','Export CSV');c.id='vx-risk-csv';c.type='button';
 c.addEventListener('click',()=>csv('device-risk.csv',[['rank','device','score','risk','open','critical','high','known_exploited','exposed','overdue','fixable','no_fix','top_cves']].concat(rows.map((p,i)=>[i+1,p.host,p.score,p.risk,p.open,p.critical,p.high,p.kev,p.exposed,p.overdue,p.fixable,p.no_fix,(p.top||[]).join(' ')]))));box.append(c);}
function list(){const rows=filtered(),box=$('vx-list');box.replaceChildren(...rows.slice(0,shown).map(cveCard));if(!rows.length)box.append(n('p','empty','No vulnerabilities match these filters.'));
 $('vx-shown').textContent=rows.length?`Showing ${Math.min(shown,rows.length)} of ${rows.length}`:'';$('vx-more').hidden=rows.length<=shown;}
function bindControls(){for(const id of ['vx-search','vx-level','vx-fix','vx-host','vx-kev','vx-status'])$(id).addEventListener(id==='vx-search'?'input':'change',()=>{shown=150;list();});
 $('vx-more').addEventListener('click',()=>{shown+=150;list();});
 $('vx-export').addEventListener('click',()=>{const rows=[['CVE','Level','Known exploited','CVSS','EPSS','Package','Device','Installed','Fixed in','Confidence','First seen','Fix by','Overdue','Accepted until','Accepted reason','Proposed fix']];
  for(const c of filtered())for(const h of c.hosts)rows.push([c.cve,c.level,c.kev||c.exploited?'yes':'no',c.cvss??'',c.epss??'',c.package,h.host,h.installed,h.fixed||'',h.confidence,day(h.first_seen),h.due?day(h.due):'',h.overdue?'yes':'no',h.accepted?day(h.accepted.until):'',h.accepted?h.accepted.reason:'',(h.fix||c.fix).text]);
  csv('hyperx-vulnerabilities.csv',rows);});}
async function vPoll(){if(vBusy||location.hash!=='#vulnerabilities'||document.hidden)return;vBusy=true;try{V=await getJSON('/api/vulnerabilities');vRender();}catch(e){$('vx-state').textContent='Unavailable: '+e.message;}finally{vBusy=false;}}

// ------------------------------------------------------------------------------------------- Software inventory
let I=null,iBusy=false,dev=null;
function iRender(){const hosts=I.hosts||[];const rep=hosts.filter(h=>!h.waiting);
 $('ix-state').textContent=I.sampled?'Collected '+when(I.sampled):'Waiting for the collector';
 $('ix-kpis').replaceChildren(kpi('Devices reporting',rep.length+' / '+hosts.length,'Sent after every patch scan'),kpi('Packages and programs',rep.reduce((a,h)=>a+(h.packages||0),0).toLocaleString(),'Across all devices'),
  kpi('Waiting for inventory',hosts.length-rep.length,'Agent update or next patch scan',hosts.length-rep.length?'warning':'healthy'),kpi('Older than 7 days',rep.filter(h=>h.stale).length,'Device offline or scans failing',rep.some(h=>h.stale)?'warning':'healthy'));
 $('ix-devices').replaceChildren(table(['Device','Operating system','Software','Kernel or updates','Hardware','CPU and memory','Inventory'],hosts.map(h=>{
  const b=n('button','linkish',h.name);b.type='button';b.disabled=!!h.waiting;b.addEventListener('click',()=>openDevice(h.name));const hw=h.hardware||{};
  return [b,h.os||'Waiting',h.waiting?'—':(h.packages||0).toLocaleString()+(h.truncated?' (list capped)':''),h.kernel||(h.hotfixes?h.hotfixes+(h.hotfixes===1?' update':' updates')+' installed':''),
   [[hw.vendor,hw.model].filter(Boolean).join(' '),hw.serial?'serial '+hw.serial:''].filter(Boolean).join(' · '),
   [hw.cpu&&(hw.cpu+(hw.cores?' ('+hw.cores+' threads)':'')),hw.memory_mb?(hw.memory_mb/1024).toFixed(1)+' GB':''].filter(Boolean).join(' · '),h.waiting?'Waiting':(h.stale?'Stale · ':'')+when(h.received)];}),'ix-table'));}
async function openDevice(name){dev=null;const box=$('ix-device');box.hidden=false;box.replaceChildren(n('p','muted','Loading '+name+'…'));
 try{dev=await getJSON('/api/inventory/host?name='+encodeURIComponent(name));}catch(e){box.replaceChildren(n('p','empty',e.message));return;}
 const head=n('div','sectionhead');add(head,n('h2','',name+' · software'),n('span','',(dev.os_label||'')+' · '+dev.packages.length+' items'));
 const f=n('input');f.type='search';f.placeholder='Filter this list…';f.setAttribute('aria-label','Filter packages');
 const ex=n('button','button secondary','Export CSV');ex.type='button';ex.addEventListener('click',()=>csv(name+'-software.csv',[['Name','Version','Architecture','Source package','Publisher']].concat(dev.packages.map(p=>[p.name,p.version,p.arch,p.source,p.vendor]))));
 const vx=n('a','button secondary','Vulnerabilities on '+name);vx.href='#vulnerabilities';vx.addEventListener('click',()=>{setTimeout(()=>{const s=$('vx-host');if(s){s.value=name;s.dispatchEvent(new Event('change'));}},300);});
 const tools=add(n('div','vx-controls'),f,ex,vx);const slot=n('div');
 const draw=()=>{const q=f.value.toLowerCase();const rows=dev.packages.filter(p=>!q||p.name.toLowerCase().includes(q)||(p.vendor||'').toLowerCase().includes(q)||(p.source||'').toLowerCase().includes(q));
  slot.replaceChildren(table(dev.kind==='windows'?['Program','Version','Publisher','Architecture']:['Package','Version','Architecture','Source package'],rows.slice(0,3000).map(p=>dev.kind==='windows'?[p.name,p.version,p.vendor,p.arch]:[p.name,p.version,p.arch,p.source&&p.source!==p.name?p.source+(p.source_version&&p.source_version!==p.version?' '+p.source_version:''):''])));};
 f.addEventListener('input',draw);box.replaceChildren(head,tools,slot);
 if(dev.kind==='windows'&&dev.hotfixes.length)box.append(n('p','muted small','Installed updates: '+dev.hotfixes.join(', ')));draw();box.scrollIntoView({block:'start',behavior:'smooth'});}
let sTimer=null;function search(){clearTimeout(sTimer);const q=$('ix-search').value.trim();if(q.length<2){$('ix-results').replaceChildren();return;}
 sTimer=setTimeout(async()=>{try{const d=await getJSON('/api/inventory/search?q='+encodeURIComponent(q));$('ix-results').replaceChildren(n('p','muted',d.rows.length?(d.truncated?'First 2000 results':d.rows.length+' result'+(d.rows.length>1?'s':'')):'Not installed on any device.'),
  d.rows.length?table(['Device','Name','Version','Publisher or source'],d.rows.map(r=>[r.host,r.name,r.version,r.vendor||(r.source!==r.name?r.source:'')])):n('span'));}catch(e){$('ix-results').replaceChildren(n('p','empty',e.message));}},250);}
async function iPoll(){if(iBusy||location.hash!=='#inventory'||document.hidden)return;iBusy=true;try{I=await getJSON('/api/inventory');iRender();}catch(e){$('ix-state').textContent='Unavailable: '+e.message;}finally{iBusy=false;}}
$('ix-search').addEventListener('input',search);
const poll=()=>{vPoll();iPoll();};window.addEventListener('hashchange',poll);document.addEventListener('visibilitychange',poll);setInterval(poll,60000);poll();})();
