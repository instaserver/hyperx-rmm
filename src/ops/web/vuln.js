/* HyperX RMM Vulnerability Intelligence 1.0 and Software inventory 1.0: read-only pages. Every value is rendered as
   text (CSP: no inline script). Nothing on these pages changes a device; fixes go through Patch management. */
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
function csv(name,rows){const q=v=>{const s=String(v??'');return /[",\n]/.test(s)?'"'+s.replace(/"/g,'""')+'"':s;};const blob=new Blob([rows.map(r=>r.map(q).join(',')).join('\n')+'\n'],{type:'text/csv'});
 const a=n('a');a.href=URL.createObjectURL(blob);a.download=name;document.body.append(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},1000);}
async function getJSON(url){const r=await fetch(url,{cache:'no-store',credentials:'same-origin',signal:AbortSignal.timeout(20000)});let d={};try{d=await r.json();}catch(e){}if(!r.ok)throw Error(d.error||('HTTP '+r.status));return d;}
const safeUrl=u=>typeof u==='string'&&/^https:\/\//.test(u)?u:null;

// ------------------------------------------------------------------------------------------- Vulnerabilities
let V=null,vBusy=false,shown=150;
function vState(){const s=$('vx-state');if(!V){s.textContent='Waiting for the collector';s.className='tag';return;}
 if(V.waiting){s.textContent='Waiting for the first run';s.className='tag';return;}
 if(!V.enabled){s.textContent='Off';s.className='tag';return;}
 const bad=Object.values(V.feeds||{}).filter(f=>!f.ok).length;s.textContent=(bad?bad+' feed'+(bad>1?'s':'')+' failed · ':'')+'Checked '+when(V.sampled);s.className='tag'+(bad?' vx-tag-warn':'');}
function vOff(){const box=$('vx-body');box.replaceChildren();const c=n('div','panel vx-off');
 add(c,n('h2','',V&&V.waiting?'Waiting for the first run':'Vulnerability Intelligence is off'),
  n('p','',V&&V.waiting?'The collector runs every 15 minutes. Software inventory arrives from each agent after its next patch scan (every 6 hours).':'Turn it on under Integrations > Vulnerability feeds. HyperX RMM then downloads public vulnerability feeds (OSV.dev, Microsoft, CISA KEV, FIRST EPSS) and compares them with the software your agents report. Device names and package lists never leave this server.'));
 const a=n('a','button','Open Vulnerability feeds');a.href='#int-vuln';c.append(a);box.append(c);}
function filtered(){const q=$('vx-search').value.trim().toLowerCase(),lv=$('vx-level').value,fx=$('vx-fix').value,host=$('vx-host').value,kev=$('vx-kev').checked;
 return (V.cves||[]).filter(c=>(lv==='all'||c.level===lv||(lv==='high+'&&(c.level==='critical'||c.level==='high')))&&(fx==='all'||(fx==='fix')===!c.no_fix)&&(!kev||c.kev||c.exploited)&&(!host||c.hosts.some(h=>h.host===host))
  &&(!q||c.cve.toLowerCase().includes(q)||(c.package||'').toLowerCase().includes(q)||(c.summary||'').toLowerCase().includes(q)||c.hosts.some(h=>h.host.toLowerCase().includes(q))));}
function cveCard(c){const d=n('details','vx-cve');d.dataset.level=TONE[c.level]||'unknown';const s=n('summary','vx-row');
 const name=n('span','vx-id',c.cve);const tags=n('span','vx-tags');tags.append(pill(c.level,c.level));if(c.kev||c.exploited)tags.append(n('span','vx-pill vx-kev','Known exploited'));if(c.no_fix)tags.append(n('span','vx-pill vx-nofix','No fix yet'));
 add(s,name,tags,n('span','vx-pkg',c.package),n('span','vx-count',c.hosts.length+' device'+(c.hosts.length>1?'s':'')),n('span','vx-why muted',(c.why||[]).join(' · ')));d.append(s);
 d.addEventListener('toggle',()=>{if(!d.open||d.dataset.filled)return;d.dataset.filled='1';const body=n('div','vx-detail');
  if(c.summary)body.append(n('p','',c.summary));
  const facts=n('div','vx-facts');const fact=(k,v)=>{if(v!==null&&v!==undefined&&v!=='')facts.append(add(n('div'),n('span','muted',k+' '),n('b','',v)));};
  fact('CVSS',c.cvss!=null?c.cvss.toFixed(1):'');fact('EPSS',c.epss!=null?(c.epss*100).toFixed(1)+'% (percentile '+Math.round((c.epss_percentile||0)*100)+')':'');fact('Published',c.published);fact('First seen here',day(c.first_seen));
  if(c.kev){fact('CISA KEV added',c.kev.added);fact('CISA due date',c.kev.due);if(c.kev.ransomware)fact('Ransomware','Known use');}
  body.append(facts);if(c.kev&&c.kev.action)body.append(n('p','vx-note','CISA required action: '+c.kev.action));
  const fix=n('div','vx-fix');add(fix,n('h4','','Proposed fix'),n('p','',c.fix.text));
  if(c.fix.command){const pre=n('pre','vx-code',c.fix.command);add(fix,pre);}
  const go=n('a','button','Open Patch management');go.href='#patches';fix.append(go);
  if(c.fix.url&&safeUrl(c.fix.url)){const kb=n('a','button secondary','Update catalog');kb.href=c.fix.url;kb.target='_blank';kb.rel='noopener noreferrer';fix.append(kb);}
  fix.append(n('p','muted small','Nothing runs automatically. Review the fix, then approve it in Patch management (a Proxmox snapshot is taken first when that integration is connected).'));body.append(fix);
  body.append(n('h4','','Affected devices'),table(['Device','Package','Installed','Fixed in','Confidence','First seen','Command'],c.hosts.map(h=>{const dev=n('a','',h.host);dev.href='#device/'+encodeURIComponent(h.host)+'/agents';
   const cmd=h.fix&&h.fix.command?copyButton(h.fix.command,'Copy command'):'—';
   return [add(n('span'),dev,h.protected?n('span','vx-pill vx-prot','Protected'):null),(h.binaries&&h.binaries.length?h.binaries.join(', '):h.package),h.installed,h.fixed||'No fix yet',h.confidence,day(h.first_seen),cmd];})));
  const refs=(c.refs||[]).map(safeUrl).filter(Boolean);if(refs.length){const ul=n('ul','vx-refs');for(const r of refs){const li=n('li'),a=n('a','',r);a.href=r;a.target='_blank';a.rel='noopener noreferrer';li.append(a);ul.append(li);}body.append(n('h4','','References'),ul);}
  d.append(body);});return d;}
function vRender(){vState();const box=$('vx-body');if(!V||V.waiting||!V.enabled){vOff();return;}
 if(!box.querySelector('#vx-list')){box.replaceChildren(...$('vx-template').content.cloneNode(true).children);bindControls();}
 const s=V.summary||{};$('vx-kpis').replaceChildren(kpi('Critical, fix available',s.fixable_critical??0,'Patch these first',s.fixable_critical?'critical':'healthy'),kpi('High, fix available',s.fixable_high??0,'Fixed packages or updates exist',s.fixable_high?'warning':'healthy'),
  kpi('Known exploited',s.kev??0,'CISA KEV or Microsoft',s.kev?'critical':'healthy'),kpi('Devices affected',s.hosts_affected??0,(s.cves??0)+' CVEs, '+(s.findings??0)+' findings'),
  kpi('Waiting for a vendor fix',s.no_fix??0,'Listed, alerts only if exploited'),kpi('Resolved in 30 days',s.resolved_30d??0,s.mttr_days!=null?'Mean time to fix '+s.mttr_days+' days':'Closed by the next inventory scan'));
 const feeds=$('vx-feeds');feeds.replaceChildren();for(const [k,f] of Object.entries(V.feeds||{}))feeds.append(n('span','vx-pill '+(f.ok?'vx-ok':'vx-bad'),k+(f.ok?'':' failed')+(f.error?': '+f.error:'')));
 const hosts=new Set();for(const c of V.cves||[])for(const h of c.hosts)hosts.add(h.host);const sel=$('vx-host'),cur=sel.value;sel.replaceChildren(add(n('option','','All devices'),));sel.firstChild.value='';
 for(const h of [...hosts].sort()){const o=n('option','',h);o.value=h;sel.append(o);}sel.value=hosts.has(cur)?cur:'';
 list();const cov=Object.entries(V.coverage||{}).filter(([,v])=>!/^(OSV|MSRC) /.test(v));$('vx-coverage').replaceChildren(cov.length?table(['Device','Not checked because'],cov.sort()):n('p','muted','Every device with a software inventory is checked.'));
 $('vx-resolved').replaceChildren((V.resolved||[]).length?table(['Device','CVE','Package','First seen','Resolved'],V.resolved.map(r=>[r.host,r.cve,r.package,day(r.first_seen),when(r.resolved_at)])):n('p','muted','No findings resolved in the last 30 days.'));
 $('vx-attrib').replaceChildren(...(V.attribution||[]).map(t=>n('p','',t)));}
function list(){const rows=filtered(),box=$('vx-list');box.replaceChildren(...rows.slice(0,shown).map(cveCard));if(!rows.length)box.append(n('p','empty','No vulnerabilities match these filters.'));
 $('vx-shown').textContent=rows.length?`Showing ${Math.min(shown,rows.length)} of ${rows.length}`:'';$('vx-more').hidden=rows.length<=shown;}
function bindControls(){for(const id of ['vx-search','vx-level','vx-fix','vx-host','vx-kev'])$(id).addEventListener(id==='vx-search'?'input':'change',()=>{shown=150;list();});
 $('vx-more').addEventListener('click',()=>{shown+=150;list();});
 $('vx-export').addEventListener('click',()=>{const rows=[['CVE','Level','Known exploited','CVSS','EPSS','Package','Device','Installed','Fixed in','Confidence','First seen','Proposed fix']];
  for(const c of filtered())for(const h of c.hosts)rows.push([c.cve,c.level,c.kev||c.exploited?'yes':'no',c.cvss??'',c.epss??'',c.package,h.host,h.installed,h.fixed||'',h.confidence,day(h.first_seen),(h.fix||c.fix).text]);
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
