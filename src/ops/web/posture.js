/* HyperX RMM Security posture 1.0: read-only page. One column per check, one row per device. Every value is rendered as
   text (CSP: no inline script). Nothing here changes a device, and nothing is fixed automatically. */
(()=>{'use strict';const $=id=>document.getElementById(id);if(!$('posture'))return;
const n=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
const add=(p,...c)=>{p.append(...c.filter(x=>x!==null&&x!==undefined));return p;};
const when=t=>Number.isFinite(t)?new Date(t*1000).toLocaleString([], {month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}):'—';
const ago=t=>{if(!Number.isFinite(t))return '—';const s=Math.max(0,Date.now()/1000-t);return s<90?'just now':s<5400?Math.round(s/60)+' min ago':s<172800?Math.round(s/3600)+' h ago':Math.round(s/86400)+' days ago';};
const CHECKS=[['antivirus','Antivirus','Microsoft Defender or another registered product, signature age'],['firewall','Firewall','Windows profiles; ufw, firewalld or nftables'],
 ['encryption','Disk encryption','BitLocker; LUKS or ZFS encryption'],['secure_boot','Secure Boot','UEFI Secure Boot state'],['admins','Administrators','Local Administrators; sudo, wheel and sudoers'],
 ['updates','Automatic updates','unattended-upgrades or dnf-automatic (Linux)']];
const LEVEL={critical:'Critical',warning:'Warning',unknown:'No data',info:'Information',healthy:'OK',na:'Not applicable'};
const RANK={critical:0,warning:1,unknown:2,info:3,healthy:4,na:5};
let D=null,busy=false,open=new Set();
function pill(c){if(c&&c.level==='na'){const s=n('span','ps-na','—');s.title=c.text;s.setAttribute('aria-label',c.text);return s;}const lev=c&&LEVEL[c.level]?c.level:'unknown';const s=n('span','ps-pill ps-'+lev);s.append(n('i','ps-dot'),n('span','',c?c.text:'No data'));
 s.title=LEVEL[lev]+(c&&c.detail&&c.detail.length?'\n'+c.detail.join('\n'):'');return s;}
function kpi(key,label){const hosts=(D.hosts||[]).filter(h=>h.state==='current'&&h.checks[key]&&h.checks[key].level!=='na');
 const bad=hosts.filter(h=>['critical','warning'].includes(h.checks[key].level));const crit=bad.some(h=>h.checks[key].level==='critical');
 const c=n('article','card kpi ps-kpi');c.dataset.level=!hosts.length?'unknown':crit?'critical':bad.length?'warning':'healthy';c.tabIndex=0;c.setAttribute('role','button');
 c.title='Show devices with '+label.toLowerCase()+' findings';const go=()=>{$('ps-show').value='issues';$('ps-show').dataset.check=key;render();};
 c.addEventListener('click',go);c.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();go();}});
 return add(c,n('div','label',label),n('div','value',hosts.length?(bad.length?bad.length+' to fix':'All OK'):'—'),n('div','detail',hosts.length?hosts.length+' device'+(hosts.length>1?'s':'')+' checked':'No reports yet'));}
function rows(){const q=$('ps-search').value.trim().toLowerCase(),kind=$('ps-kind').value,show=$('ps-show').value,only=$('ps-show').dataset.check||'';
 return (D.hosts||[]).filter(h=>(!kind||h.kind===kind)&&(!q||h.name.toLowerCase().includes(q)||(h.os||'').toLowerCase().includes(q))
  &&(show==='all'||(show==='waiting'?h.state!=='current':h.state==='current'&&Object.entries(h.checks).some(([k,c])=>(!only||k===only)&&['critical','warning'].includes(c.level)))))
  .sort((a,b)=>(RANK[a.level]??9)-(RANK[b.level]??9)||a.name.localeCompare(b.name));}
function detail(h){const tr=n('tr','ps-detail'),td=n('td');td.colSpan=CHECKS.length+2;const g=n('div','ps-detail-grid');
 for(const [k,label] of CHECKS){const c=h.checks[k];if(!c||c.level==='na')continue;const box=n('div','ps-box');box.dataset.level=c.level==='info'||c.level==='na'?'unknown':c.level;
  add(box,n('h4','',label),pill(c));const ul=n('ul');for(const line of c.detail||[])ul.append(n('li','',line));if(ul.children.length)box.append(ul);g.append(box);}
 const foot=n('p','muted ps-small','Reported '+when(h.sampled)+(h.version?' by agent '+h.version:'')+'. Changes on the device show here within an hour. Fix findings on the device or through Patch management; HyperX RMM does not change them for you.');
 add(td,g,foot);tr.append(td);return tr;}
function render(){if(!D)return;const t=$('ps-time');
 if(D.waiting&&!(D.hosts||[]).length){t.textContent='Waiting for collection';}else{t.textContent='Collected '+ago(D.sampled);}
 const k=$('ps-kpis');k.replaceChildren(...CHECKS.map(([key,label])=>kpi(key,label)));
 const show=$('ps-show');if(show.value!=='issues')delete show.dataset.check;
 const list=rows(),wrap=$('ps-table');
 if(!(D.hosts||[]).length){wrap.replaceChildren(n('p','muted ps-empty','No agents are enrolled yet. Add an agent, and its security posture appears here within a few minutes.'));$('ps-note').textContent='';return;}
 const tbl=n('table','ps-table'),head=n('tr');head.append(n('th','','Device'));for(const [,label,hint] of CHECKS){const th=n('th','',label);th.title=hint;head.append(th);}head.append(n('th','','Reported'));
 const tb=n('tbody');
 for(const h of list){const tr=n('tr','ps-row');tr.dataset.psLevel=h.level;tr.tabIndex=0;tr.setAttribute('aria-expanded',open.has(h.name)?'true':'false');
  const dev=n('td','ps-dev'),a=n('a','',h.name);a.href='#device/'+encodeURIComponent(h.name)+'/agents';a.addEventListener('click',e=>e.stopPropagation());
  add(dev,a,n('small','muted',h.os||(h.kind==='windows'?'Windows':'Linux')));tr.append(dev);
  if(h.state==='waiting'){const td=n('td','muted ps-wait','No posture report yet. The agent sends one within an hour of updating to a release with posture checks.');td.colSpan=CHECKS.length;tr.append(td);}
  else for(const [key] of CHECKS){const td=n('td');td.append(pill(h.checks[key]));tr.append(td);}
  const rep=n('td','ps-when',h.state==='stale'?'Stale · '+ago(h.sampled):ago(h.sampled));if(h.state==='stale')rep.classList.add('ps-stale');tr.append(rep);
  const toggle=()=>{if(h.state==='waiting')return;open.has(h.name)?open.delete(h.name):open.add(h.name);render();};
  tr.addEventListener('click',toggle);tr.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();toggle();}});
  tb.append(tr);if(open.has(h.name)&&h.state!=='waiting')tb.append(detail(h));}
 if(!list.length){const tr=n('tr'),td=n('td','muted','No device matches this filter.');td.colSpan=CHECKS.length+2;tr.append(td);tb.append(tr);}
 add(tbl,add(n('thead'),head),tb);wrap.replaceChildren(tbl);
 const s=D.settings||{};const notes=[];if(D.waiting)notes.push(D.waiting+' device'+(D.waiting>1?'s have':' has')+' not sent a posture report yet.');if(D.stale)notes.push(D.stale+' report'+(D.stale>1?'s are':' is')+' older than '+(s.stale_hours||3)+' hours.');
 notes.push('Select a device for the details. Defender signatures warn after '+Math.round((s.signature_warning_hours||72)/24)+' days. Thresholds, the expected administrators and the automatic-update policy are set in /etc/hyperx-rmm/ops/posture.json (see docs/POSTURE.md).');
 $('ps-note').textContent=notes.join(' ');}
function csv(){if(!D)return;const q=v=>{let s=String(v??'');if(/^[=+\-@\t\r]/.test(s))s="'"+s;return /[",\n]/.test(s)?'"'+s.replace(/"/g,'""')+'"':s;};
 const out=[['Device','Kind','Operating system','Reported',...CHECKS.flatMap(([,l])=>[l,l+' level'])]];
 for(const h of rows())out.push([h.name,h.kind,h.os||'',h.sampled?new Date(h.sampled*1000).toISOString():'',...CHECKS.flatMap(([k])=>{const c=h.checks[k];return c?[c.text,LEVEL[c.level]||c.level]:['',''];})]);
 const blob=new Blob([out.map(r=>r.map(q).join(',')).join('\n')+'\n'],{type:'text/csv'});const a=n('a');a.href=URL.createObjectURL(blob);a.download='security-posture.csv';document.body.append(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},1000);}
async function load(){if(busy||$('posture').hidden)return;busy=true;
 try{const r=await fetch('/api/posture',{cache:'no-store',credentials:'same-origin',signal:AbortSignal.timeout(20000)});if(!r.ok)throw Error('HTTP '+r.status);D=await r.json();render();}
 catch(e){$('ps-time').textContent='Posture unavailable';}finally{busy=false;}}
$('ps-search').addEventListener('input',render);$('ps-kind').addEventListener('change',render);$('ps-show').addEventListener('change',()=>{delete $('ps-show').dataset.check;render();});$('ps-csv').addEventListener('click',csv);
window.addEventListener('hashchange',()=>setTimeout(load,0));setTimeout(load,300);setInterval(load,60000);
})();
