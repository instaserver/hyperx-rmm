'use strict';/* HX RMM AUDIT 1.0.0: Administration > Audit log (read only). */
const $=id=>document.getElementById(id);
const SERVICES={identity:'Sign-in & users',command:'Command',remote:'Remote',ops:'Dashboard','update-center':'Update Center',audit:'Audit log'};
const RESULTS={ok:'Done',failed:'Failed',refused:'Refused',error:'Error'};
const ACTIONS={'sign-in':'Signed in','sign-out':'Signed out','two-factor.setup-start':'Two-factor setup started','two-factor.enable':'Two-factor turned on',
 'sessions.end':'Sessions ended','user.create':'Account created','user.reset':'Password reset','user.disable':'Account disabled','user.enable':'Account enabled',
 'user.revoke':'Sessions revoked','user.reset2fa':'Two-factor reset','user.role':'Role changed','user.delete':'Account removed',
 'session.start':'Remote session opened','session.end':'Remote session closed','writer.start':'Audit log writer started','audit.export':'Audit log exported',
 'run':'Command run','bulk':'Command run on several devices','ack':'Command result acknowledged','enable':'Command turned on','disable':'Command turned off',
 'enrollment.enable':'Agent enrollment turned on','enrollment.disable':'Agent enrollment turned off','install':'Release installed','rollback':'Release rolled back',
 'upload':'Release uploaded','token':'GitHub access saved','forget':'GitHub access removed','networks':'Networks changed','check':'Checked for releases',
 'scripts.run':'Script run','scripts.run.cancel':'Script run cancelled','scripts.script':'Script saved','scripts.script.delete':'Script deleted',
 'scripts.group':'Device group saved','scripts.group.delete':'Device group deleted','remove-upload':'Uploaded release removed'};
const FAILED_SIGNIN={failed:'Sign-in failed',refused:'Sign-in refused'};
let rows=[],total=0,open=new Set(),loading=false;
const when=ms=>ms?new Date(ms).toLocaleString(undefined,{year:'numeric',month:'short',day:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'}):'—';
function label(r){if(r.action==='sign-in'&&FAILED_SIGNIN[r.result])return FAILED_SIGNIN[r.result];if(ACTIONS[r.action])return ACTIONS[r.action];const base=r.action.split('.');for(let i=base.length-1;i>0;i--){const k=base.slice(0,i).join('.');if(ACTIONS[k])return ACTIONS[k]+': '+base.slice(i).join(' ');}return r.action.replace(/[._-]+/g,' ').replace(/^./,c=>c.toUpperCase());}
function filters(){const f=new URLSearchParams(),d=$('days').value;
 if(d==='custom'){if($('from').value)f.set('since',new Date($('from').value+'T00:00:00').getTime());if($('to').value)f.set('until',new Date($('to').value+'T00:00:00').getTime()+86400000);}
 else if(+d)f.set('since',Date.now()-(+d)*86400000);
 for(const k of ['service','actor','result','q']){const v=$(k).value.trim();if(v)f.set(k,v);}return f;}
async function get(path,f){const r=await fetch('/updates/api/'+path+(f&&String(f)?'?'+f:''),{cache:'no-store',credentials:'same-origin',headers:{'X-HX-Update':'1'}});
 if(r.status===401){window.top.location.href='/auth/';throw Error('Sign in again');}
 if(!r.ok){let m='Audit log unavailable ('+r.status+')';try{m=(await r.json()).error||m;}catch(e){}throw Error(m);}return r;}
function fill(sel,items,names){const keep=sel.value,first=sel.options[0];sel.replaceChildren(first);for(const v of items){const o=document.createElement('option');o.value=v;o.textContent=names&&names[v]||v;sel.append(o);}if(keep&&!items.includes(keep)){const o=document.createElement('option');o.value=keep;o.textContent=names&&names[keep]||keep;sel.append(o);}sel.value=keep;}
function cell(tr,v,c){const td=document.createElement('td');td.textContent=v;if(c)td.className=c;tr.append(td);return td;}
function detail(r){const tr=document.createElement('tr');tr.className='detail';const td=document.createElement('td');td.colSpan=7;const dl=document.createElement('dl');
 const add=(k,v)=>{const dt=document.createElement('dt'),dd=document.createElement('dd');dt.textContent=k;dd.textContent=v;dl.append(dt,dd);};
 add('Record','#'+r.seq);add('Time (UTC)',new Date(r.ts).toISOString());add('Recorded by',r.origin+' (system account of the service)');add('Action',r.action);
 for(const [k,v] of Object.entries(r.detail||{}))add(k.replace(/_/g,' '),Array.isArray(v)?v.join(', '):v===null?'—':typeof v==='object'?JSON.stringify(v):String(v));
 add('SHA-256',r.hash);td.append(dl);tr.append(td);return tr;}
function render(){const tb=$('rows');tb.replaceChildren();
 for(const r of rows){const tr=document.createElement('tr');tr.className='ev';tr.tabIndex=0;tr.setAttribute('aria-expanded',open.has(r.seq)?'true':'false');
  cell(tr,when(r.ts));cell(tr,r.actor||'—');cell(tr,r.client||'—');cell(tr,SERVICES[r.service]||r.service);
  const a=cell(tr,label(r),'act');const why=r.detail&&(r.detail.reason||r.detail.error);if(why){const s=document.createElement('small');s.textContent=why;a.append(s);}
  cell(tr,r.target||'—','on');cell(tr,RESULTS[r.result]||r.result,'r-'+r.result);
  const toggle=()=>{open.has(r.seq)?open.delete(r.seq):open.add(r.seq);render();};tr.onclick=toggle;tr.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();toggle();}};
  tb.append(tr);if(open.has(r.seq))tb.append(detail(r));}
 $('empty').hidden=rows.length>0;$('older').hidden=!(total>rows.length&&rows.length);
 $('summary').textContent=total?`${total.toLocaleString()} record${total===1?'':'s'} match${total===1?'es':''}`+(rows.length<total?`, showing the newest ${rows.length.toLocaleString()}. Click a record for details.`:'. Click a record for details.'):'';}
async function load(more){if(loading)return;loading=true;$('refresh').disabled=true;if(!more)$('summary').textContent='Loading…';
 try{const f=filters();if(more&&rows.length)f.set('before',rows[rows.length-1].seq);f.set('limit',200);const d=await(await get('audit',f)).json();
  if(more)rows=rows.concat(d.events);else{rows=d.events;total=d.total;}fill($('service'),d.services||[],SERVICES);fill($('actor'),d.actors||[]);render();
  if(d.empty)$('summary').textContent='Nothing recorded yet. Records start when the audit log writer (hxaudit) runs.';}
 catch(e){$('summary').textContent=e.message;}finally{loading=false;$('refresh').disabled=false;}}
async function verify(){const b=$('integrity');$('verify').disabled=true;b.className='integrity';b.replaceChildren(Object.assign(document.createElement('strong'),{textContent:'Checking integrity…'}));
 try{const v=await(await get('audit/verify')).json(),cp=v.checkpoints||{};b.replaceChildren();b.className='integrity '+(v.ok?'ok':'bad');
  const s=document.createElement('strong');s.textContent=v.ok?'✓ Intact':'✗ The audit log was changed';b.append(s);
  const t=document.createElement('span');t.textContent=v.ok?`${v.records.toLocaleString()} records, every hash matches${cp.found?`, and ${cp.matched} of ${cp.found} journal checkpoints match`:''}. Newest record #${v.head.seq}:`:[v.problem&&v.problem.reason].concat(cp.problems||[]).filter(Boolean).join('. ')+'. Keep a copy of /var/lib/hyperx-rmm/audit and the journal of hxaudit for investigation.';b.append(t);
  if(v.ok){const c=document.createElement('code');c.textContent=v.head.hash;c.title='Keep this hash somewhere else to prove later that the log up to here is unchanged';b.append(c);}}
 catch(e){b.className='integrity bad';b.replaceChildren(Object.assign(document.createElement('strong'),{textContent:'Integrity check unavailable'}),Object.assign(document.createElement('span'),{textContent:e.message}));}
 finally{$('verify').disabled=false;}}
async function csv(){const b=$('csv');b.disabled=true;try{const blob=await(await get('audit/export',filters())).blob();const a=document.createElement('a');a.href=URL.createObjectURL(blob);a.download='hyperx-audit-'+new Date().toISOString().slice(0,10)+'.csv';document.body.append(a);a.click();setTimeout(()=>{URL.revokeObjectURL(a.href);a.remove();},1000);}
 catch(e){$('summary').textContent=e.message;}finally{b.disabled=false;}}
let typing;$('q').oninput=()=>{clearTimeout(typing);typing=setTimeout(()=>load(false),350);};
for(const id of ['service','actor','result','from','to'])$(id).onchange=()=>load(false);
$('days').onchange=()=>{const c=$('days').value==='custom';$('from-l').hidden=$('to-l').hidden=!c;load(false);};
$('refresh').onclick=()=>load(false);$('older').onclick=()=>load(true);$('verify').onclick=verify;$('csv').onclick=csv;
load(false);verify();setInterval(()=>{if(!document.hidden&&!open.size&&rows.length<=200)load(false);},60000);
