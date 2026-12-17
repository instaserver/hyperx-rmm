'use strict';
// HX HYPER-V 1.0.0 — the VMs of every Hyper-V host with the HyperX Windows agent (read only, nothing to set up).
// Uses the helpers of integrations.js ($, el, api, msg, guard, table, when, tag, S, load). Data is rendered as text.
const HV_LEVEL={healthy:['Healthy','ok'],warning:['Warning','warn'],critical:['Critical','bad'],none:['No hosts','']};
window.hxHyperVRender=function(){
 const x=S.hyperv;const t=$('hyperv-tag'),box=$('hyperv-summary');if(!x||!t||!box)return;
 const lv=HV_LEVEL[x.level]||HV_LEVEL.none;t.textContent=x.hosts.length?`${x.hosts.length} host${x.hosts.length===1?'':'s'}`:'No hosts';t.className='tag'+(lv[1]?' '+lv[1]:'');
 box.replaceChildren();
 if(!x.hosts.length){box.append(el('p','small muted','No Hyper-V host has reported yet. Install the HyperX agent on a Hyper-V host (Windows Server or Windows with Hyper-V): its VMs appear here within 15 minutes.'));$('hyperv-check').hidden=true;$('hyperv-alerts').hidden=true;return;}
 const s=x.summary||{};
 box.append(el('p','small',`${s.running} of ${s.total} VMs running · ${s.with_agent} with a HyperX agent · checked ${when(x.checked)}`));
 const bad=(x.problems||[]);
 if(bad.length)box.append(table(['Level','Problem'],bad.map(q=>[tag(q.level==='info'?'Note':q.level==='warning'?'Warning':'Critical',q.level==='critical'?'bad':q.level==='warning'?'warn':''),q.text])));
 else box.append(el('p','small','No problems.'));
 const d=el('details');d.append(el('summary','small','Hosts and VMs'));
 d.append(table(['Hyper-V host','VMs','Running','Last report'],x.hosts.map(h=>[h.name,String(h.vms),String(h.running),(h.stale?'⚠ ':'')+when(h.sampled)])));
 if((x.table?.rows||[]).length)d.append(table(x.table.head,x.table.rows));box.append(d);
 $('hyperv-check').hidden=false;const al=$('hyperv-alerts');al.hidden=false;al.textContent=x.alerts?'Alerts off':'Alerts on';};
$('hyperv-check').addEventListener('click',()=>guard($('hyperv-check'),async()=>{await api('hyperv/check',{});msg('Hyper-V reports read again.');await load();}));
$('hyperv-alerts').addEventListener('click',()=>guard($('hyperv-alerts'),async()=>{const on=!S.hyperv.alerts;await api('hyperv/alerts',{on});msg(`Hyper-V: alerts ${on?'on':'off'}.`);await load();}));
if(S)window.hxHyperVRender();
