'use strict';
// HX MICROSOFT 365 TENANT HEALTH 1.0.0 — licences, MFA registration and risk of Microsoft 365 tenants (read only).
// Uses the helpers of integrations.js ($, el, api, msg, guard, table, when, wizard, tag, S, load). Data is rendered as text.
const ML={healthy:['Healthy','ok'],warning:['Warning','warn'],critical:['Critical','bad'],unknown:['Not read','warn']};
const GUIDRE=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i,DOMRE=/^[a-z0-9][a-z0-9-]{0,62}(\.[a-z0-9][a-z0-9-]{0,62})+$/i;
function mDetails(x){const i=x.info||{},d=el('details');d.append(el('summary','small','Details'));
 if((i.facts||[]).length)d.append(table(['',''],i.facts.map(f=>[f[0],f[1]])));
 const p=i.problems||[];if(p.length)d.append(table(['Level','Problem'],p.map(q=>[tag(q.level==='info'?'Note':q.level==='warning'?'Warning':'Critical',q.level==='critical'?'bad':q.level==='warning'?'warn':''),q.text])));
 if((i.licences?.rows||[]).length)d.append(table(i.licences.head,i.licences.rows));
 if((i.risks?.rows||[]).length)d.append(table(i.risks.head,i.risks.rows));
 d.append(el('p','small muted',`Tenant ${x.tenant_id} · app ${x.client_id}`+(x.added_by?` · added by ${x.added_by}`:'')));return d;}
function mSummary(x){const i=x.info||{};if(x.error&&x.failures)return (x.failures>1?'Cannot be read: ':'Last reading failed: ')+x.error;
 const bad=(i.problems||[]).filter(p=>p.level!=='info');return bad.length?bad.slice(0,2).map(p=>p.text).join(' · ')+(bad.length>2?` · and ${bad.length-2} more`:''):'No problems';}
window.hxM365Render=function(){
 const all=S.m365?.tenants||[];const t=$('m365-tag'),box=$('m365-summary');if(!t||!box)return;
 const worst=all.some(x=>x.level==='critical')?'bad':all.some(x=>x.level!=='healthy')?'warn':'ok';
 t.textContent=all.length?all.length+(all.length===1?' tenant':' tenants'):'None';t.className='tag'+(all.length?' '+worst:'');box.replaceChildren();
 if(!all.length){box.append(el('p','small muted','No tenant added yet.'));return;}
 for(const x of all){const i=x.info||{},row=el('div','appl-row'),lv=ML[x.level]||ML.unknown;
  const head=el('div','appl-head');head.append(el('b','',x.name),tag(lv[0],lv[1]),el('span','small muted',[i.tenant||'',x.client_name?'client '+x.client_name:'','checked '+when(x.checked)].filter(Boolean).join(' · ')));
  const acts=el('span','row appl-acts');
  const chk=el('button','secondary small','Check now');chk.type='button';chk.addEventListener('click',()=>guard(chk,async()=>{const r=await api('m365/check',{name:x.name});msg(r.error?x.name+' could not be read: '+r.error:x.name+' read again.',!!r.error);await load();}));
  const again=el('button','secondary small','Change');again.type='button';again.addEventListener('click',()=>openM365(x));
  const al=el('button','secondary small',x.alerts?'Alerts off':'Alerts on');al.type='button';al.addEventListener('click',()=>guard(al,async()=>{await api('m365/alerts',{name:x.name,on:!x.alerts});msg(`${x.name}: alerts ${x.alerts?'off':'on'}.`);await load();}));
  const rm=el('button','secondary small','Remove');rm.type='button';rm.addEventListener('click',()=>{if(confirm(`Remove ${x.name}? Its client secret is deleted from the RMM server. Delete the app registration in the tenant too if nothing else uses it.`))guard(rm,async()=>{await api('m365/remove',{name:x.name});msg(x.name+' removed.');await load();});});
  acts.append(chk,again,al,rm);
  row.append(head,el('p','small'+(x.level==='critical'?' bad-text':x.level==='healthy'?'':' warn-text'),mSummary(x)),mDetails(x),acts);box.append(row);}};

let mwOk=false,mwEditing=null;
const MW=wizard($('mw'),{onStep(n){if(n===3)$('mw-secret-note').hidden=!mwEditing;if(n===4){mwOk=false;$('mw-save').disabled=true;$('mw-result').replaceChildren();}}});
function mwBody(){return {name:$('mw-name').value.trim().toUpperCase(),client:$('mw-client').value||null,tenant_id:$('mw-tenant').value.trim(),client_id:$('mw-app').value.trim(),client_secret:$('mw-secret').value.trim(),alerts:$('mw-alerts').checked};}
$('mw-ids-next').addEventListener('click',e=>{const b=mwBody();let bad='';
 if(!/^[A-Z0-9][A-Z0-9-]{0,62}$/.test(b.name))bad='Give the tenant a short name: letters, digits and dashes, for example CONTOSO.';
 else if(!mwEditing&&(S.m365?.tenants||[]).some(x=>x.name===b.name))bad=b.name+' already exists. Use "Change" on its row, or choose another name.';
 else if(!GUIDRE.test(b.tenant_id)&&!DOMRE.test(b.tenant_id))bad='Enter the Directory (tenant) ID, a GUID, or the tenant domain such as example.onmicrosoft.com.';
 else if(!GUIDRE.test(b.client_id))bad='Enter the Application (client) ID: a GUID from the app registration\'s Overview.';
 else if(!b.client_secret&&!(mwEditing&&mwEditing.tenant_id===b.tenant_id.toLowerCase()&&mwEditing.client_id===b.client_id.toLowerCase()))bad='Paste the client secret\'s Value.';
 if(bad){e.stopImmediatePropagation();msg(bad,true);return;}msg('');},true);
$('mw-show').addEventListener('click',()=>{const i=$('mw-secret');i.type=i.type==='password'?'text':'password';$('mw-show').textContent=i.type==='password'?'Show':'Hide';});
$('mw-test').addEventListener('click',()=>guard($('mw-test'),async()=>{$('mw-result').replaceChildren();$('mw-save').disabled=true;mwOk=false;
 try{const d=await api('m365/test',mwBody()),i=d.info,lv=ML[i.level]||ML.unknown,r=el('div','result ok');
  r.append(el('h3','',`Connected to ${i.tenant||'the tenant'}`+(i.domain?' · '+i.domain:'')));
  const p=el('p','small');p.append(tag(lv[0],lv[1]),' '+((i.problems||[]).map(q=>q.text).slice(0,3).join(' · ')||'No problems found.'));r.append(p);
  if((i.facts||[]).length)r.append(table(['',''],i.facts.map(f=>[f[0],f[1]])));
  $('mw-result').append(r);mwOk=true;$('mw-save').disabled=false;}
 catch(e){const r=el('div','result bad');r.append(el('h3','','Not connected'),el('p','',e.message));$('mw-result').append(r);}}));
$('mw-save').addEventListener('click',()=>guard($('mw-save'),async()=>{if(!mwOk)return;const b=mwBody();await api('m365/save',b);$('mw').hidden=true;$('mw-secret').value='';msg(`${b.name} added. HyperX RMM reads it every hour.`);await load();}));
function openM365(x){if(!S)return;mwEditing=x||null;
 const sel=$('mw-client');sel.replaceChildren(el('option','','None'));sel.firstChild.value='';
 for(const [id,name] of (S.m365?.clients||[])){const o=el('option','',name);o.value=id;sel.append(o);}
 $('mw-title').textContent=x?`Change ${x.name}`:'Add a Microsoft 365 tenant';
 $('mw-name').value=x?.name||'';$('mw-name').readOnly=!!x;$('mw-client').value=x?.client||'';$('mw-tenant').value=x?.tenant_id||'';$('mw-app').value=x?.client_id||'';$('mw-secret').value='';
 $('mw-alerts').checked=x?x.alerts:true;$('mw-result').replaceChildren();MW.open();}
$('m365-open').addEventListener('click',()=>openM365(null));
if(S)window.hxM365Render();
