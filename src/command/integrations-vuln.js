'use strict';
// HX VULNERABILITY INTELLIGENCE 1.0: the Vulnerability feeds card and wizard. Uses $, el, api, guard, msg, wizard and
// load from integrations.js. The NVD API key is sent once and never shown again.
(()=>{if(!$('card-vuln'))return;
const VW=wizard($('vw'));
window.hxVulnRender=function(){const v=S.vuln||{},t=$('vuln-tag'),box=$('vuln-summary');box.replaceChildren();
 t.textContent=v.enabled?'On':'Off';t.className='tag'+(v.enabled?' ok':'');
 $('vuln-open').textContent=v.enabled?'Change settings':'Turn on';$('vuln-off').hidden=$('vuln-run').hidden=$('vuln-page').hidden=!v.enabled;
 if(v.enabled){const feeds=Object.entries(v.feeds||{}).filter(([,on])=>on).map(([k])=>({osv:'OSV.dev',msrc:'Microsoft',kev:'CISA KEV',epss:'EPSS',nvd:'NVD'})[k]);
  box.append(el('p','small','Feeds: '+feeds.join(', ')+' · alerts: '+(v.notify==='off'?'off':v.notify+' and above')+(v.changed_by?' · changed by '+v.changed_by:'')));
  const last=v.last;if(last&&last.enabled&&last.summary){const s=last.summary;box.append(el('p','small',`Last check ${when(last.sampled)}: ${s.cves||0} CVEs on ${s.hosts_affected||0} devices, ${s.fixable_critical||0} critical and ${s.fixable_high||0} high with a fix, ${s.kev||0} known exploited.`));
   const bad=Object.entries(last.feeds||{}).filter(([,f])=>!f.ok);if(bad.length)box.append(el('p','small warn-text','Failed: '+bad.map(([k,f])=>k+' ('+(f.error||'error')+')').join('; ')));}
  else box.append(el('p','small muted','The first check runs within 15 minutes of turning it on. Downloading the feeds can take a few minutes.'));}};
function fill(){const v=S.vuln||{},f=v.feeds||{};for(const k of ['osv','msrc','kev','epss','nvd'])$('vw-'+k).checked=f[k]!==false&&(k!=='nvd'||f.nvd===true);
 $('vw-months').value=String(v.msrc_months||6);$('vw-hide').checked=v.hide_unimportant!==false;$('vw-notify').value=v.notify||'high';for(const k of SLA)$('vw-sla-'+k).value=String((v.sla||{})[k]||DEF_SLA[k]);$('vw-key').value='';clearKey=false;
 $('vw-key-note').textContent=v.nvd_key_set?'An NVD API key is saved. Leave the box empty to keep it.':'No NVD API key saved.';$('vw-result').replaceChildren();
 $('vw-save').textContent=v.enabled?'Save':'Save and turn on';}
let clearKey=false;
const SLA=['critical','high','medium','low'],DEF_SLA={critical:7,high:30,medium:90,low:180};
$('vw-key-clear').addEventListener('click',()=>{clearKey=true;$('vw-key').value='';$('vw-key-note').textContent='The saved key will be removed when you save.';});
$('vuln-open').addEventListener('click',()=>{if(!S)return;fill();VW.open();});
$('vw-save').addEventListener('click',()=>guard($('vw-save'),async()=>{
 const body={feeds:{osv:$('vw-osv').checked,msrc:$('vw-msrc').checked,kev:$('vw-kev').checked,epss:$('vw-epss').checked,nvd:$('vw-nvd').checked},msrc_months:+$('vw-months').value,
  hide_unimportant:$('vw-hide').checked,sla:Object.fromEntries(SLA.map(k=>[k,Math.round(+$('vw-sla-'+k).value)])),notify:$('vw-notify').value,nvd_api_key:$('vw-key').value.trim(),clear_nvd_key:clearKey};
 try{const d=await api('vuln/save',body);$('vw').hidden=true;$('vw-key').value='';msg('Vulnerability feeds saved'+(d.started?'. The first check has started; results appear under Protection > Vulnerabilities in a few minutes.':'. The next check runs within 15 minutes.'));await load();}
 catch(e){const r=el('div','result bad');r.append(el('p','',e.message));$('vw-result').replaceChildren(r);throw e;}}));
$('vuln-run').addEventListener('click',()=>guard($('vuln-run'),async()=>{const d=await api('vuln/run',{});msg(d.started?'Check started. Results appear in a few minutes.':'Could not start the check now; it runs again within 15 minutes.',!d.started);}));
$('vuln-off').addEventListener('click',()=>{if(confirm('Turn the vulnerability feeds off? The software inventory keeps working; findings stop updating and no alerts are sent.'))guard($('vuln-off'),async()=>{await api('vuln/off',{});msg('Vulnerability feeds turned off.');await load();});});
if(S)window.hxVulnRender();})();
