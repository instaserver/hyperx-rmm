'use strict';
// HX APPLIANCE INTEGRATIONS 1.1.0 — Home Assistant, OPNsense, pfSense, UniFi Network, TrueNAS and VMware vCenter (read only).
// Uses the helpers of integrations.js ($, el, api, msg, guard, table, when, wizard, tag, S, load) and of
// integrations-storage.js (certBox, netHints). All data is rendered as text (CSP: no inline script or style).
const AK={
 homeassistant:{label:'Home Assistant',card:'homeassistant',name:'HA01',url:'https://ha.example.com:8123',token:'Long-lived access token',
  hint:'The address you open Home Assistant with, over HTTPS: https://ha.example.com:8123 or https://192.0.2.40:8123.',port:'8123 by default'},
 opnsense:{label:'OPNsense',card:'opnsense',name:'FW01',url:'https://fw01.example.com',
  hint:'The address of the OPNsense web interface: https://fw01.example.com or https://192.0.2.1 (add the port if you moved it from 443).',port:'443 by default'},
 pfsense:{label:'pfSense',card:'opnsense',name:'FW01',url:'https://fw01.example.com',token:'REST API key',
  hint:'The address of the pfSense web interface: https://fw01.example.com or https://192.0.2.1 (add the port if you moved it from 443).',port:'443 by default'},
 unifi:{label:'UniFi Network',card:'unifi',name:'UNIFI01',url:'https://unifi.example.com',token:'UniFi API key',
  hint:'A UniFi OS console by its address (https://192.0.2.1), or a self-hosted UniFi Network application with its port (https://unifi.example.com:8443).',port:'443 on a console, 8443 self-hosted'},
 truenas:{label:'TrueNAS',card:'truenas',name:'NAS02',url:'https://nas02.example.com',token:'TrueNAS API key',
  hint:'The address you open TrueNAS with, over HTTPS: https://nas02.example.com or https://192.0.2.50.',port:'443 by default',user:'TrueNAS user name',userDefault:'hx-rmm'},
 vmware:{label:'VMware vCenter',card:'vmware',name:'VCENTER01',url:'https://vcenter.example.com',token:'Password',
  hint:'The address of vCenter Server (not of an ESXi host), over HTTPS: https://vcenter.example.com or https://192.0.2.60.',port:'443 by default',user:'vCenter user name (with its domain)',userDefault:'hx-rmm@vsphere.local'}};
const LEVEL={healthy:['Healthy','ok'],warning:['Warning','warn'],critical:['Critical','bad'],unknown:['Not read','warn']};

// ---------------------------------------------------------------- cards
function aDetails(x){const i=x.info||{},d=el('details');d.append(el('summary','small','Details'));
 if((i.facts||[]).length)d.append(table(['',''],i.facts.map(f=>[f[0],f[1]])));
 const p=(i.problems||[]);if(p.length)d.append(table(['Level','Problem'],p.map(q=>[tag(q.level==='info'?'Note':q.level==='warning'?'Warning':'Critical',q.level==='critical'?'bad':q.level==='warning'?'warn':''),q.text])));
 const t=i.table||{};if((t.rows||[]).length)d.append(table(t.head,t.rows));
 d.append(el('p','small muted',`${x.url}`+(x.username?` · user ${x.username}`:'')+(x.pinned?' · certificate pinned':'')+(x.added_by?` · added by ${x.added_by}`:'')));return d;}
function aSummary(x){const i=x.info||{};const bad=(i.problems||[]).filter(p=>p.level!=='info');
 if(x.error&&x.failures)return (x.failures>1?'Cannot be read: ':'Last reading failed: ')+x.error;
 return bad.length?bad.slice(0,2).map(p=>p.text).join(' · ')+(bad.length>2?` · and ${bad.length-2} more`:''):((i.problems||[]).map(p=>p.text).slice(0,2).join(' · ')||'No problems');}
window.hxAppliancesRender=function(){
 const all=S.appliances?.systems||[];
 for(const card of ['homeassistant','opnsense','unifi','truenas','vmware']){
  const sys=all.filter(x=>AK[x.kind]?.card===card);const t=$(card+'-tag');if(!t)continue;
  const worst=sys.some(x=>x.level==='critical')?'bad':sys.some(x=>x.level!=='healthy')?'warn':'ok';
  t.textContent=sys.length?sys.length+' connected':'None';t.className='tag'+(sys.length?' '+worst:'');
  const box=$(card+'-summary');box.replaceChildren();
  if(!sys.length){box.append(el('p','small muted','Nothing connected yet.'));continue;}
  for(const x of sys){const i=x.info||{},row=el('div','appl-row');const lv=LEVEL[x.level]||LEVEL.unknown;
   const head=el('div','appl-head');head.append(el('b','',x.name),tag(lv[0],lv[1]),el('span','small muted',[card==='opnsense'?x.label:'',i.version?'version '+i.version:'',i.host||'','checked '+when(x.checked)].filter(Boolean).join(' · ')));
   const acts=el('span','row appl-acts');
   const chk=el('button','secondary small','Check now');chk.type='button';chk.addEventListener('click',()=>guard(chk,async()=>{const r=await api('appliances/check',{name:x.name});msg(r.error?x.name+' could not be read: '+r.error:x.name+' read again.',!!r.error);await load();}));
   const again=el('button','secondary small','Sign in again');again.type='button';again.addEventListener('click',()=>openAppliance(x.kind,x));
   const al=el('button','secondary small',x.alerts?'Alerts off':'Alerts on');al.type='button';al.addEventListener('click',()=>guard(al,async()=>{await api('appliances/alerts',{name:x.name,on:!x.alerts});msg(`${x.name}: alerts ${x.alerts?'off':'on'}.`);await load();}));
   const rm=el('button','secondary small','Remove');rm.type='button';rm.addEventListener('click',()=>{if(confirm(`Remove ${x.name}? Its stored credentials are deleted from the RMM server. Delete the account or key on ${x.label} too if nothing else uses it.`))guard(rm,async()=>{await api('appliances/remove',{name:x.name});msg(x.name+' removed.');await load();});});
   acts.append(chk,again,al,rm);
   row.append(head,el('p','small'+(x.level==='critical'?' bad-text':x.level==='healthy'?'':' warn-text'),aSummary(x)),aDetails(x),acts);box.append(row);}}};

// ---------------------------------------------------------------- wizard
let awKind='homeassistant',awPin=null,awTested=false,awEditing=null;
const AW=wizard($('aw'),{onStep(n){if(n===5){awTested=false;$('aw-save').disabled=true;}}});
function awUrl(){let v=$('aw-url').value.trim().replace(/\/+$/,'');if(v&&!/^[a-z]+:\/\//i.test(v))v='https://'+v;try{const u=new URL(v);return u.protocol==='https:'&&!u.username&&(u.pathname==='/'||u.pathname==='')&&!u.search?u.origin:null;}catch(e){return null;}}
function awSame(){return !!awEditing&&awEditing.url===awUrl()&&(!AK[awKind].user||awEditing.username===$('aw-user').value.trim());}
$('aw-url-next').addEventListener('click',e=>{const n=$('aw-name').value.trim().toUpperCase();
 if(!/^[A-Z0-9][A-Z0-9-]{0,62}$/.test(n)){e.stopImmediatePropagation();msg(`Give the system a short name: letters, digits and dashes, for example ${AK[awKind].name}.`,true);return;}
 if(!awEditing&&(S.appliances?.systems||[]).some(x=>x.name===n)){e.stopImmediatePropagation();msg(n+' already exists. Use "Sign in again" on its row, or choose another name.',true);return;}
 const u=awUrl();if(!u){e.stopImmediatePropagation();msg('Enter an https:// address with only host and port, for example '+AK[awKind].url,true);return;}
 msg('');$('aw-name').value=n;$('aw-url').value=u;$('aw-keep-note').hidden=!awSame();},true);
$('aw-cred-next').addEventListener('click',e=>{
 if(AK[awKind].user&&!$('aw-user').value.trim()){e.stopImmediatePropagation();msg(awKind==='vmware'?'Enter the vCenter user name, for example hx-rmm@vsphere.local.':'Enter the TrueNAS user name the key belongs to.',true);return;}
 const empty=!$('aw-token').value.trim()||(awKind==='opnsense'&&!$('aw-key').value.trim());
 if(empty&&!awSame()){e.stopImmediatePropagation();msg(awEditing?'The address or account changed: paste the credentials again.':'Paste the credentials first.',true);return;}msg('');},true);
$('aw-show').addEventListener('click',()=>{for(const id of ['aw-token','aw-key']){const i=$(id);i.type=i.type==='password'?'text':'password';}$('aw-show').textContent=$('aw-token').type==='password'?'Show':'Hide';});
// OPNsense's key file holds "key=..." and "secret=..." lines: pasting the whole file into either field fills both.
for(const id of ['aw-key','aw-token'])$(id).addEventListener('paste',e=>{if(awKind!=='opnsense')return;const t=(e.clipboardData||window.clipboardData)?.getData('text')||'';
 const k=/^\s*key=(\S+)/m.exec(t),s=/^\s*secret=(\S+)/m.exec(t);if(k&&s){e.preventDefault();$('aw-key').value=k[1];$('aw-token').value=s[1];}});
function awBody(){const b={kind:awKind,name:$('aw-name').value.trim().toUpperCase(),url:awUrl(),token:$('aw-token').value.trim(),pin:awPin,alerts:$('aw-alerts').checked};
 if(awKind==='opnsense'){b.key=$('aw-key').value.trim();b.secret=b.token;delete b.token;}
 if(AK[awKind].user)b.username=$('aw-user').value.trim();
 if(awKind==='vmware'){b.password=b.token;delete b.token;}return b;}
function awShow(d){const i=d.info,r=el('div','result ok');const lv=LEVEL[i.level]||LEVEL.unknown;
 r.append(el('h3','',`Connected to ${i.product}${i.version?' '+i.version:''}`+(i.host?' · '+i.host:'')));
 const p=el('p','small');p.append(tag(lv[0],lv[1]),' '+((i.problems||[]).map(q=>q.text).slice(0,3).join(' · ')||'No problems found.'));r.append(p);
 if((i.facts||[]).length)r.append(table(['',''],i.facts.map(f=>[f[0],f[1]])));
 const t=i.table||{};if((t.rows||[]).length)r.append(table(t.head,t.rows.slice(0,30)));
 if(d.pin)r.append(el('p','small muted','Certificate trusted by its fingerprint.'));$('aw-result').replaceChildren(r);}
function awHints(t){const h=netHints(t,AK[awKind].port);const add=x=>h.append(el('li','',x));
 if(/HTTP 401|refused the credentials|refused the user name|did not accept/.test(t))add('Create a new key or token (step 2) and paste it again, whole and without spaces.');
 if(/HTTP 403|does not let|privilege|Read-only Administrator/.test(t))add('The account may not read this. Give it the privileges or role of step 2, then test again.');
 if(/HTTP 404|does not answer like|no \/api/.test(t))add('This address answers, but not as '+AK[awKind].label+'. Check the address and port, and the version named in step 1.');
 return h;}
async function awTest(btn){await guard(btn,async()=>{msg('');$('aw-result').replaceChildren();$('aw-save').disabled=true;
 try{const d=await api('appliances/test',awBody());$('aw-cert').hidden=true;awShow(d);awTested=true;$('aw-save').disabled=false;}
 catch(e){const x=e.data||{};if(x.certificate){certBox($('aw-cert'),x.certificate,!!x.changed,awUrl(),(pin,b)=>{awPin=pin;awTest(b);});return;}
  $('aw-cert').hidden=true;const r=el('div','result bad');r.append(el('h3','','Not connected'),el('p','',e.message),awHints(e.message));$('aw-result').replaceChildren(r);}});}
$('aw-test').addEventListener('click',()=>awTest($('aw-test')));
$('aw-save').addEventListener('click',()=>guard($('aw-save'),async()=>{if(!awTested)return;const b=awBody();await api('appliances/save',b);$('aw').hidden=true;$('aw-token').value='';$('aw-key').value='';
 msg(`${b.name} added. HyperX RMM reads it every five minutes.`);await load();}));
function openAppliance(kind,x){if(!S)return;awKind=kind;awEditing=x||null;awPin=null;awTested=false;const k=AK[kind];
 for(const e of $('aw').querySelectorAll('[data-kind]'))e.hidden=e.dataset.kind!==kind;
 $('aw-title').textContent=x?`Sign in again: ${x.name}`:`Add ${kind==='unifi'?'a UniFi console':kind==='truenas'?'a TrueNAS system':kind==='vmware'?'a vCenter':k.label}`;
 $('aw-name').value=x?.name||'';$('aw-name').readOnly=!!x;$('aw-name').placeholder=k.name;$('aw-url').value=x?.url||'';$('aw-url').placeholder=k.url;$('aw-url-hint').textContent=k.hint;
 $('aw-user-field').hidden=!k.user;$('aw-user-label').textContent=k.user||'';$('aw-user').value=x?.username||k.userDefault||'';$('aw-key-field').hidden=kind!=='opnsense';
 $('aw-token-label').textContent=kind==='opnsense'?'API secret (the secret= line)':k.token;$('aw-token').value='';$('aw-key').value='';$('aw-keep-note').hidden=!x;
 $('aw-alerts').checked=x?x.alerts:true;$('aw-result').replaceChildren();$('aw-cert').hidden=true;AW.open();}
for(const b of document.querySelectorAll('[data-appliance-open]'))b.addEventListener('click',()=>openAppliance(b.dataset.applianceOpen,null));
if(S)window.hxAppliancesRender();
// HX RMM LAYOUT 2.1: Virtualization › Hosts › Add host opens this wizard straight away (?only=vmware&add=vmware).
(()=>{const k=new URLSearchParams(location.search).get('add');if(!k||!AK[k])return;let n=0;(function wait(){if(S){openAppliance(k,null);return;}if(++n<150)setTimeout(wait,100);})();})();
