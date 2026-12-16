'use strict';
// HX INTEGRATIONS (Phase 5) — Synology and package mirror wizards. Uses the helpers of integrations.js ($, el, api, msg,
// guard, table, when, wizard, S, load). All data is rendered as text (CSP: no inline script or style).
const dsm=f=>'DSM '+String(f||'?').replace(/^DSM\s*/,'');
const gb=n=>n==null?'—':n>=1e12?(n/1e12).toFixed(1)+' TB':n>=1e9?(n/1e9).toFixed(1)+' GB':(n/1e6).toFixed(0)+' MB';
const volPct=v=>v.used!=null&&v.total?Math.round(100*v.used/v.total)+' %':'—';
const VOL_OK=new Set(['normal']),DISK_OK=new Set(['normal','initialized','not_initialized','notinitialized','hotspare','hot_spare','not_use','none']);
function stateTag(ok,text){return tag(text,ok?'ok':'warn');}

// ---------------------------------------------------------------- shared: certificate trust box
function certBox(box,c,changed,address,onTrust){box.hidden=false;box.replaceChildren();const r=el('div','result');
 r.append(el('h3','',changed?'The certificate changed':'This server uses a certificate that is not publicly trusted'),
  el('p','small','That is normal for a self-signed certificate (DSM\'s own certificate is one) or an internal CA. Check that this is really your server before trusting it: compare the SHA-256 fingerprint below with the one you see yourself.'));
 const dl=el('div','small');for(const [k,v] of [['Subject',c.subject],['Issuer',c.issuer],['Expires',c.notafter]])if(v)dl.append(el('div','',k+': '+v));
 r.append(dl,el('p','fpr',c.sha256.match(/../g).join(':').toUpperCase()));
 const how=el('details');how.append(el('summary','','How to see the fingerprint yourself'));const ul=el('ul','howto');
 ul.append(el('li','','Browser: open the address, click the padlock or the "Not secure" warning in the address bar → Certificate → Details, and read "SHA-256 fingerprint".'));
 let hp='host:443';try{const u=new URL(address);hp=u.hostname+':'+(u.port||'443');}catch(e){}
 const li=el('li','','Terminal (from any computer that reaches it, the RMM server included):');const code=el('div','code');code.append(el('pre','',`openssl s_client -connect ${hp} </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256`));li.append(code);ul.append(li);how.append(ul);r.append(how);
 const lab=el('label','check-label'),cb=el('input');cb.type='checkbox';lab.append(cb,' I compared the fingerprint. Trust this certificate.');r.append(lab);
 const again=el('button','','Test again with this certificate');again.type='button';again.addEventListener('click',()=>{if(!cb.checked){msg('Tick the box first, after comparing the fingerprint.',true);return;}onTrust(c.sha256,again);});
 const row=el('div','row');row.append(again);r.append(row);box.append(r);}
function netHints(t,port){const h=el('ul','hints');const add=x=>h.append(el('li','',x));
 if(/name not found/.test(t))add('The RMM server cannot resolve this name. Use the IP address, or add the name to your DNS.');
 if(/connection refused|timed out|no route/.test(t))add(`Check the address and port${port?' ('+port+')':''}, and that a firewall allows the RMM server to reach it.`);
 if(/TLS/.test(t))add('The server must answer HTTPS on this port. DSM\'s plain HTTP port (5000) does not work; use the HTTPS port (5001 by default).');
 if(/redirects/.test(t))add('Use the final address that the browser ends up on, with https:// and the port.');
 return h;}

// ---------------------------------------------------------------- cards
window.hxStorageRender=function(){
 const sys=S.synology?.systems||[];const st=$('synology-tag');st.textContent=sys.length?sys.length+' NAS':'None';st.className='tag'+(sys.length?' ok':'');
 const box=$('synology-summary');box.replaceChildren();
 if(sys.length)box.append(table(['NAS','Model','Volumes','Drives','Options',''],sys.map(x=>{const i=x.info||{},vols=i.volumes||[],disks=i.disks||[];
  const vtxt=vols.map(v=>`${v.label} ${volPct(v)}${VOL_OK.has(v.status)?'':' ('+v.status.replace(/_/g,' ')+')'}`).join(', ')||'—';
  const bad=disks.filter(d=>!DISK_OK.has(d.status));const dtxt=disks.length?(bad.length?bad.map(d=>d.name+' '+d.status).join(', '):disks.length+' normal'):'—';
  const opts=[x.capacity_alerts?'capacity alerts on':'capacity alerts off',x.two_factor?'2FA device trusted':'',x.pinned?'certificate pinned':''].filter(Boolean).join(' · ');
  const b=el('span','row');
  const chk=el('button','secondary small','Check now');chk.type='button';chk.addEventListener('click',()=>guard(chk,async()=>{await api('synology/check',{name:x.name});msg(x.name+' read again.');await load();}));
  const al=el('button','secondary small',x.capacity_alerts?'Alerts off':'Alerts on');al.type='button';al.addEventListener('click',()=>guard(al,async()=>{await api('synology/alerts',{name:x.name,on:!x.capacity_alerts});msg(`Capacity alerts ${x.capacity_alerts?'off':'on'} for ${x.name}. The dashboard follows within five minutes.`);await load();}));
  const ed=el('button','secondary small','Sign in again');ed.type='button';ed.addEventListener('click',()=>openSynology(x));
  const rm=el('button','secondary small','Remove');rm.type='button';rm.addEventListener('click',()=>{if(confirm(`Remove ${x.name}? Its stored password is deleted from the RMM server. Delete the ${x.username} account in DSM too if nothing else uses it.`))guard(rm,async()=>{await api('synology/remove',{name:x.name});msg(x.name+' removed.');await load();});});
  b.append(chk,al,ed,rm);
  return [x.name,`${i.model||'?'} · ${dsm(i.firmware)}`,vtxt,dtxt,opts+` · checked ${when(i.checked)}`,b];})));
 else box.append(el('p','small muted','No Synology NAS yet.'));
 const m=S.mirror||{};const mt=$('mirror-tag');mt.textContent=m.configured?'Connected':'Not connected';mt.className='tag'+(m.configured?' ok':'');
 const mb=$('mirror-summary');mb.replaceChildren();
 if(m.configured){const s=m.info?.status||{},g=m.info?.storage;
  mb.append(el('p','small',`${m.name} · ${m.url}`),el('p','small muted',`Health ${s.state||'?'} · sync ${s.sync||'?'} · repositories ${s.current||'?'}`+(g?` · ${g.percent!=null?Math.round(g.percent)+' % used':gb(g.used)+' used'}`:'')+` · checked ${when(m.info?.checked)}`+(m.pinned?' · certificate pinned':'')+(m.added_by?` · connected by ${m.added_by}`:'')));}
 $('mirror-open').textContent=m.configured?'Change':'Connect a package mirror';$('mirror-remove').hidden=!m.configured;};

// ---------------------------------------------------------------- Synology wizard
let swPin=null,swTested=false,swEditing=null;
const SW=wizard($('sw'),{onStep(n){if(n===5){swTested=false;$('sw-save').disabled=true;}}});
function swUrl(){let v=$('sw-url').value.trim().replace(/\/+$/,'');if(v&&!/^[a-z]+:\/\//i.test(v))v='https://'+v;try{const u=new URL(v);return u.protocol==='https:'&&!u.username&&(u.pathname==='/'||u.pathname==='')&&!u.search?u.origin:null;}catch(e){return null;}}
$('sw-url-next').addEventListener('click',e=>{const n=$('sw-name').value.trim().toUpperCase();
 if(!/^[A-Z0-9][A-Z0-9-]{0,62}$/.test(n)){e.stopImmediatePropagation();msg('Give the NAS a short name: letters, digits and dashes, for example NAS01.',true);return;}
 if(!swEditing&&(S.synology?.systems||[]).some(x=>x.name===n)){e.stopImmediatePropagation();msg(n+' already exists. Use "Sign in again" on its row, or choose another name.',true);return;}
 const u=swUrl();if(!u){e.stopImmediatePropagation();msg('Enter an https:// address with only host and port, for example https://nas01.example.com:5001',true);return;}
 msg('');$('sw-name').value=n;$('sw-url').value=u;},true);
$('sw-user-next').addEventListener('click',e=>{if(!$('sw-user').value.trim()){e.stopImmediatePropagation();msg('Enter the DSM user name.',true);return;}
 if(!$('sw-pass').value&&!(swEditing&&swEditing.url===swUrl()&&swEditing.username===$('sw-user').value.trim())){e.stopImmediatePropagation();msg('Enter the password.',true);return;}msg('');},true);
$('sw-show').addEventListener('click',()=>{const i=$('sw-pass');i.type=i.type==='password'?'text':'password';$('sw-show').textContent=i.type==='password'?'Show':'Hide';});
function swBody(){return {name:$('sw-name').value.trim().toUpperCase(),url:swUrl(),username:$('sw-user').value.trim(),password:$('sw-pass').value,otp:$('sw-otp').value.trim()||undefined,pin:swPin,capacity_alerts:$('sw-alerts').checked};}
function swShow(d){const i=d.info,r=el('div','result ok');
 const disks=i.disks||[],bad=disks.filter(x=>!DISK_OK.has(x.status));
 r.append(el('h3','',`Connected to ${i.model||'Synology'} · ${dsm(i.firmware)}`),
  el('p','small',`${(i.volumes||[]).length} volume(s), ${disks.length} drive(s)`+(bad.length?`, ${bad.length} not normal`:', all normal')+(d.two_factor?'. DSM now trusts HyperX RMM as a device: no code is needed again.':'.')));
 if((i.volumes||[]).length)r.append(table(['Volume','Status','Used','Size','Use'],i.volumes.map(v=>[v.label,stateTag(VOL_OK.has(v.status),v.status.replace(/_/g,' ')),gb(v.used),gb(v.total),volPct(v)])));
 if(disks.length)r.append(table(['Drive','Model','Status','Temperature'],disks.map(x=>[x.name,x.model||'—',stateTag(DISK_OK.has(x.status),x.status.replace(/_/g,' ')),x.temp!=null?x.temp+' °C':'—'])));
 if(d.pin)r.append(el('p','small muted','Certificate trusted by its fingerprint.'));$('sw-result').replaceChildren(r);}
async function swTest(btn){await guard(btn,async()=>{msg('');$('sw-result').replaceChildren();$('sw-save').disabled=true;
 try{const d=await api('synology/test',swBody());$('sw-cert').hidden=true;$('sw-otp-field').hidden=true;$('sw-otp').value='';swShow(d);swTested=true;$('sw-save').disabled=false;}
 catch(e){const x=e.data||{};
  if(x.certificate){certBox($('sw-cert'),x.certificate,!!x.changed,swUrl(),(pin,b)=>{swPin=pin;swTest(b);});return;}
  $('sw-cert').hidden=true;
  if(x.otp){$('sw-otp-field').hidden=false;$('sw-otp-user').textContent=$('sw-user').value.trim();$('sw-otp').focus();}
  const r=el('div','result bad');r.append(el('h3','',x.otp?'Two-factor code needed':'Not connected'),el('p','',e.message),netHints(e.message,'5001 by default'));
  if(/administrators group|no volumes/.test(e.message))r.append(el('p','small','Add the account to the administrators group (step 2), then test again.'));
  $('sw-result').replaceChildren(r);}});}
$('sw-test').addEventListener('click',()=>swTest($('sw-test')));
$('sw-save').addEventListener('click',()=>guard($('sw-save'),async()=>{if(!swTested)return;const b=swBody();delete b.otp;await api('synology/save',b);$('sw').hidden=true;$('sw-pass').value='';msg(b.name+' added. Storage & backup and the overview show it within five minutes.');await load();}));
function openSynology(x){swEditing=x||null;swPin=null;swTested=false;$('sw-result').replaceChildren();$('sw-cert').hidden=true;$('sw-otp-field').hidden=true;$('sw-otp').value='';$('sw-pass').value='';
 $('sw-name').value=x?.name||'';$('sw-name').readOnly=!!x;$('sw-url').value=x?.url||'';$('sw-user').value=x?.username||'hx-rmm';$('sw-alerts').checked=x?x.capacity_alerts:true;$('sw-pass-note').hidden=!x;
 $('sw-title').textContent=x?'Sign in again: '+x.name:'Add a Synology NAS';SW.open();}
$('synology-open').addEventListener('click',()=>{if(S)openSynology(null);});

// ---------------------------------------------------------------- package mirror wizard
let mwPin=null,mwTested=false;
const MW=wizard($('mw'),{onStep(n){if(n===2)mwCurl();if(n===3){mwTested=false;$('mw-save').disabled=true;}}});
function mwUrl(){let v=$('mw-url').value.trim();if(v&&!/^[a-z]+:\/\//i.test(v))v='http://'+v;try{const u=new URL(v);return /^https?:$/.test(u.protocol)&&!u.username&&!u.hash?u.href:null;}catch(e){return null;}}
function mwCurl(){$('mw-curl').textContent=`curl -fsS --max-time 10 '${(mwUrl()||'http://mirror01.example.com:61209/api/v1/status').replace(/'/g,'')}' | python3 -m json.tool | head -n 40`;}
$('mw-url').addEventListener('input',mwCurl);
$('mw-url-next').addEventListener('click',e=>{const n=($('mw-name').value.trim()||'MIRROR01').toUpperCase();
 if(!/^[A-Z0-9][A-Z0-9-]{0,62}$/.test(n)){e.stopImmediatePropagation();msg('Give the mirror a short name: letters, digits and dashes, for example MIRROR01.',true);return;}
 const u=mwUrl();if(!u){e.stopImmediatePropagation();msg('Enter the full status address, for example http://mirror01.example.com:61209/api/v1/status',true);return;}
 msg('');$('mw-name').value=n;$('mw-url').value=u;},true);
function mwBody(){return {name:$('mw-name').value.trim().toUpperCase(),url:mwUrl(),pin:mwPin};}
async function mwTest(btn){await guard(btn,async()=>{msg('');$('mw-result').replaceChildren();$('mw-save').disabled=true;
 try{const d=await api('mirror/test',mwBody());$('mw-cert').hidden=true;const s=d.info.status,g=d.info.storage,r=el('div','result ok');
  r.append(el('h3','','Mirror status read'),table(['Field','Value'],[['Health',s.state],['Synchronization',s.sync],['Repositories current',s.current],['Last success',s.last],['Next job',s.next],['Activity',s.activity],['Storage',g?(g.percent!=null?Math.round(g.percent)+' % used':gb(g.used)+' of '+gb(g.total)):'not in the document']]));
  if(s.state==='Unknown')r.append(el('p','small warn-text','Health reads as Unknown: the document has no health word, its counts do not agree, or generated_epoch is older than five minutes. You can save anyway; the card stays grey until the mirror reports health.'));
  $('mw-result').replaceChildren(r);mwTested=true;$('mw-save').disabled=false;}
 catch(e){const x=e.data||{};if(x.certificate){certBox($('mw-cert'),x.certificate,!!x.changed,mwUrl(),(pin,b)=>{mwPin=pin;mwTest(b);});return;}$('mw-cert').hidden=true;
  const r=el('div','result bad');r.append(el('h3','','Not read'),el('p','',e.message),netHints(e.message));$('mw-result').replaceChildren(r);}});}
$('mw-test').addEventListener('click',()=>mwTest($('mw-test')));
$('mw-save').addEventListener('click',()=>guard($('mw-save'),async()=>{if(!mwTested)return;await api('mirror/save',mwBody());$('mw').hidden=true;msg('Package mirror connected. Monitoring → Package mirror shows it within a minute.');await load();}));
$('mirror-open').addEventListener('click',()=>{if(!S)return;const m=S.mirror||{};mwPin=null;mwTested=false;$('mw-result').replaceChildren();$('mw-cert').hidden=true;$('mw-name').value=m.name||'';$('mw-url').value=m.url||'';MW.open();});
$('mirror-remove').addEventListener('click',()=>{if(confirm('Disconnect the package mirror? Its cards disappear from the dashboard.'))guard($('mirror-remove'),async()=>{await api('mirror/remove',{});msg('Package mirror disconnected.');await load();});});
if(S)window.hxStorageRender();
