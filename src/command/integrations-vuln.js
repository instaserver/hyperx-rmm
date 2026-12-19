'use strict';
// HX VULNERABILITY INTELLIGENCE 1.1: the Vulnerability feeds card and wizard. Uses $, el, api, guard, msg, wizard and
// load from integrations.js. The NVD API key is sent once and never shown again.
(()=>{if(!$('card-vuln'))return;
const VW=wizard($('vw'));
window.hxVulnRender=function(){const v=S.vuln||{},t=$('vuln-tag'),box=$('vuln-summary');box.replaceChildren();
 t.textContent=v.enabled?'On':'Off';t.className='tag'+(v.enabled?' ok':'');
 $('vuln-open').textContent=v.enabled?'Change settings':'Turn on';$('vuln-off').hidden=$('vuln-run').hidden=$('vuln-page').hidden=!v.enabled;
 if(v.enabled){const feeds=Object.entries(v.feeds||{}).filter(([,on])=>on).map(([k])=>({osv:'OSV.dev',msrc:'Microsoft',kev:'CISA KEV',epss:'EPSS',nvd:'NVD',proxmox:'Proxmox',synology:'Synology',docker:'container images'})[k]);
  box.append(el('p','small','Feeds: '+feeds.join(', ')+' · alerts: '+(v.notify==='off'?'off':v.notify+' and above')+(v.offline?' · offline (signed bundles)':'')+(v.changed_by?' · changed by '+v.changed_by:'')));
  if(v.offline)box.append(el('p','small'+(v.bundle?'':' warn-text'),v.bundle?`Bundle created ${when(v.bundle.created)}, imported ${when(v.bundle.imported)} (${v.bundle.files} files, key ${v.bundle.fingerprint}).`:'No bundle imported yet. On the server: hyperx-rmm-vuln bundle help'));
  const last=v.last;if(last&&last.enabled&&last.summary){const s=last.summary;box.append(el('p','small',`Last check ${when(last.sampled)}: ${s.cves||0} CVEs on ${s.hosts_affected||0} devices, ${s.fixable_critical||0} critical and ${s.fixable_high||0} high with a fix, ${s.kev||0} known exploited.`));
   const fs=Object.entries(last.feeds||{});if(fs.length)box.append(el('p','small','Last good read: '+fs.map(([k,f])=>k+' '+(f.ok?when(f.last_ok||last.sampled):f.last_ok?when(f.last_ok):'never')).join(' · ')));
   const bad=fs.filter(([,f])=>!f.ok);if(bad.length)box.append(el('p','small warn-text',(bad.some(([,f])=>f.stale)?'Out of date (a warning was sent): ':'Failed: ')+bad.map(([k,f])=>k+(f.stale?', not updated for a day':'')+' ('+(f.error||'error')+')').join('; ')));}
  else box.append(el('p','small muted','The first check runs within 15 minutes of turning it on. Downloading the feeds can take a few minutes.'));}};
const BUNDLE_CLI=['# 1. On this server: what the bundle must hold (no device names or package lists)','hyperx-rmm-vuln bundle request > request.json','',
 '# 2. On a computer with internet access (python3 and openssl), with request.json copied over:','git clone --depth 1 https://github.com/instaserver/hyperx-rmm.git','python3 hyperx-rmm/src/ops/vuln/hxvuln.py bundle create --request request.json --out feeds.hxvuln --key signing.key','',
 '# 3. Copy feeds.hxvuln (and, the first time, signing.pub) to this server, then:','hyperx-rmm-vuln bundle trust signing.pub     # once','hyperx-rmm-vuln bundle import feeds.hxvuln','hyperx-rmm-vuln run'].join('\n');
function fill(){const v=S.vuln||{},f=v.feeds||{};for(const k of ['osv','msrc','kev','epss','nvd','proxmox','synology','docker'])$('vw-'+k).checked=f[k]!==false&&(k!=='nvd'||f.nvd===true);
 $('vw-offline').checked=v.offline===true;$('vw-offline-box').open=v.offline===true;$('vw-bundle-cli').textContent=BUNDLE_CLI;
 $('vw-bundle-note').textContent=(v.bundle_key?'A bundle signing key is trusted. ':'No bundle signing key is trusted yet. ')+(v.bundle?'Last bundle created '+when(v.bundle.created)+'.':'No bundle imported yet.');
 $('vw-months').value=String(v.msrc_months||6);$('vw-hide').checked=v.hide_unimportant!==false;$('vw-notify').value=v.notify||'high';for(const k of SLA)$('vw-sla-'+k).value=String((v.sla||{})[k]||DEF_SLA[k]);$('vw-key').value='';clearKey=false;
 $('vw-key-note').textContent=v.nvd_key_set?'An NVD API key is saved. Leave the box empty to keep it.':'No NVD API key saved.';$('vw-result').replaceChildren();
 $('vw-save').textContent=v.enabled?'Save':'Save and turn on';}
let clearKey=false;
const SLA=['critical','high','medium','low'],DEF_SLA={critical:7,high:30,medium:90,low:180};
$('vw-key-clear').addEventListener('click',()=>{clearKey=true;$('vw-key').value='';$('vw-key-note').textContent='The saved key will be removed when you save.';});
$('vuln-open').addEventListener('click',()=>{if(!S)return;fill();VW.open();});
$('vw-save').addEventListener('click',()=>guard($('vw-save'),async()=>{
 const body={feeds:{osv:$('vw-osv').checked,msrc:$('vw-msrc').checked,kev:$('vw-kev').checked,epss:$('vw-epss').checked,nvd:$('vw-nvd').checked,proxmox:$('vw-proxmox').checked,synology:$('vw-synology').checked,docker:$('vw-docker').checked},offline:$('vw-offline').checked,msrc_months:+$('vw-months').value,
  hide_unimportant:$('vw-hide').checked,sla:Object.fromEntries(SLA.map(k=>[k,Math.round(+$('vw-sla-'+k).value)])),notify:$('vw-notify').value,nvd_api_key:$('vw-key').value.trim(),clear_nvd_key:clearKey};
 try{const d=await api('vuln/save',body);$('vw').hidden=true;$('vw-key').value='';msg('Vulnerability feeds saved'+(d.started?'. The first check has started; results appear under Security › Vulnerabilities in a few minutes.':'. The next check runs within 15 minutes.'));await load();}
 catch(e){const r=el('div','result bad');r.append(el('p','',e.message));$('vw-result').replaceChildren(r);throw e;}}));
$('vuln-run').addEventListener('click',()=>guard($('vuln-run'),async()=>{const d=await api('vuln/run',{});msg(d.started?'Check started. Results appear in a few minutes.':'Could not start the check now; it runs again within 15 minutes.',!d.started);}));
$('vuln-off').addEventListener('click',()=>{if(confirm('Turn the vulnerability feeds off? The software inventory keeps working; findings stop updating and no alerts are sent.'))guard($('vuln-off'),async()=>{await api('vuln/off',{});msg('Vulnerability feeds turned off.');await load();});});
if(S)window.hxVulnRender();})();
