'use strict';
// HX INTEGRATIONS 1.1.0: ?only=portainer|docker|synology|mirror shows that integration alone (its page in the dashboard).
const ONLY=new URLSearchParams(location.search).get('only');
if(window.top!==window)document.body.classList.add('embedded');  // inside the dashboard, which shows its own page heading
if(ONLY&&document.getElementById('card-'+ONLY)){document.body.classList.add('only');for(const c of document.querySelectorAll('#cards>.card'))c.hidden=c.id!=='card-'+ONLY;}
// HX INTEGRATIONS 1.0.0 — Portainer and Docker host wizards. All data is rendered as text (CSP: no inline script or style).
const $=id=>document.getElementById(id);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
let S=null,busy=false;
function msg(text,bad){const m=$('message');m.textContent=text||'';m.classList.toggle('bad',!!bad);}
async function api(path,body){
 const opt={credentials:'same-origin',cache:'no-store',headers:{'X-HX-Integrations':'1'}};
 if(body!==undefined){opt.method='POST';opt.headers['Content-Type']='application/json';opt.body=JSON.stringify(body);}
 const r=await fetch('api/'+path,opt);let d={};try{d=await r.json();}catch(e){}
 if(r.status===401||r.status===403)throw Object.assign(Error(d.error||'HyperX RMM sign-in and the administrator workstation are required.'),{data:d});
 if(!r.ok)throw Object.assign(Error(d.error||('Request failed (HTTP '+r.status+')')),{data:d});return d;}
const when=t=>t?new Date(t*1000).toLocaleString([], {month:'short',day:'numeric',hour:'2-digit',minute:'2-digit'}):'—';
function tag(text,level){return el('span','tag'+(level?' '+level:''),text);}
function table(head,rows){const t=el('table','grid'),th=el('thead'),tr=el('tr');for(const h of head)tr.append(el('th','',h));th.append(tr);const tb=el('tbody');
 for(const r of rows){const x=el('tr');for(const c of r){const td=el('td');td.append(c instanceof Node?c:document.createTextNode(c??'—'));x.append(td);}tb.append(x);}t.append(th,tb);const w=el('div','table-wrap');w.append(t);return w;}
async function guard(btn,fn){if(busy)return;busy=true;const old=btn?.textContent;if(btn){btn.disabled=true;btn.textContent='Working…';}
 try{await fn();}catch(e){msg(e.message,true);}finally{busy=false;if(btn){btn.disabled=false;btn.textContent=old;}}}

// ---------------------------------------------------------------- cards
function render(){
 const p=S.portainer,inv=p.inventory||{};$('portainer-tag').replaceChildren();const pt=$('portainer-tag');
 pt.textContent=p.configured?'Connected':'Not connected';pt.className='tag'+(p.configured?' ok':'');
 const ps=$('portainer-summary');ps.replaceChildren();
 if(p.configured){
  ps.append(el('p','small',`${p.url} · Portainer ${inv.version||'?'} · user ${inv.user||'?'}${inv.admin===false?' (not an administrator)':''}`),
   el('p','small muted',`Stacks last read ${when(inv.checked)}`+(p.pinned?' · self-signed certificate trusted by fingerprint':'')+(p.added_by?` · connected by ${p.added_by}`:'')));
  const envs=inv.environments||[],st=inv.stacks||[];
  if(envs.length)ps.append(table(['Environment','Type','Stacks'],envs.map(e=>[e.name+(e.up?'':' (down)'),e.type,st.filter(s=>s.environment===e.id).map(s=>s.name+(s.running?'':' (stopped)')).join(', ')||'none'])));
  else ps.append(el('p','small warn-text','No stacks listed yet. Click "Refresh stacks".'));
 }
 $('portainer-open').textContent=p.configured?'Run the wizard again':'Connect Portainer';$('portainer-refresh').hidden=!p.configured;$('portainer-remove').hidden=!p.configured;
 const hosts=Object.entries(S.docker.hosts||{});const dt=$('docker-tag');dt.textContent=hosts.length?hosts.length+' host'+(hosts.length>1?'s':''):'None';dt.className='tag'+(hosts.length?' ok':'');
 const ds=$('docker-summary');ds.replaceChildren();
 if(hosts.length)ds.append(table(['Device','Docker','Compose','Containers','Checked',''],hosts.map(([n,h])=>{
  const run=(h.containers||[]).filter(c=>c.state==='running').length;const box=el('span','row');
  const again=el('button','secondary small','Check again');again.type='button';again.addEventListener('click',()=>guard(again,async()=>{await api('docker/add',{host:n});msg(n+' checked again.');await load();}));
  const rm=el('button','secondary small','Remove');rm.type='button';rm.addEventListener('click',()=>{if(confirm('Remove '+n+' as a Docker host? Patching actions can no longer use Docker steps on it.'))guard(rm,async()=>{await api('docker/remove',{host:n});msg(n+' removed.');await load();});});
  box.append(again,rm);return [n,h.version,h.compose||'—',run+' running / '+(h.containers||[]).length,when(h.checked),box];})));
 else ds.append(el('p','small muted','No Docker hosts yet.'));
 for(const [n,h] of hosts)if((h.containers||[]).length)ds.append(containers(n,h));}
// HX INTEGRATIONS 1.2: restart, start or stop one container. Needs Device commands on the host; a role that needs
// four-eyes approval gets a request sent, and does the same again once someone approves it.
function containers(n,h){
 const d=el('details','dk-containers');d.append(el('summary','',`Containers on ${n} (${h.containers.length})`));
 d.append(table(['Container','State','Image','Compose project',''],h.containers.map(c=>{const box=el('span','row');
  const acts=c.state==='running'?['restart','stop']:['start'];
  for(const a of acts){const b=el('button','secondary small',a[0].toUpperCase()+a.slice(1));b.type='button';
   b.addEventListener('click',()=>{if(a==='stop'&&!confirm(`Stop ${c.name} on ${n}? It stays stopped until someone starts it (or its restart policy does).`))return;
    guard(b,async()=>{const o=await api('docker/container',{host:n,container:c.name,action:a});msg(`${c.name} on ${n}: ${a} done, ${o.state} now.`);await load();});});
   box.append(b);}
  return [c.name,c.state,c.image,c.project||'—',box];})));
 return d;}
async function load(){try{S=await api('state');render();window.hxStorageRender?.();window.hxVulnRender?.();window.hxUpsRender?.();window.hxEnterpriseRender?.();window.hxAppliancesRender?.();window.hxHyperVRender?.();window.hxM365Render?.();}catch(e){msg(e.message,true);}}

// ---------------------------------------------------------------- wizard plumbing
function wizard(root,{onStep}={}){
 let step=1;const steps=[...root.querySelectorAll('.wiz-step')];
 const show=n=>{step=n;for(const s of steps)s.hidden=+s.dataset.step!==n;for(const li of root.querySelectorAll('ol.steps li')){const k=+li.dataset.n;li.classList.toggle('on',k===n);li.classList.toggle('done',k<n);}onStep?.(n);root.scrollIntoView({block:'start',behavior:'smooth'});};
 root.addEventListener('click',e=>{const b=e.target.closest('button');if(!b)return;
  if(b.hasAttribute('data-next')){if(b.dataset.check&&!window[b.dataset.check]?.())return;show(step+1);}
  else if(b.hasAttribute('data-back'))show(step-1);
  else if(b.hasAttribute('data-close-wizard')){root.hidden=true;}
  else if(b.dataset.copy){navigator.clipboard?.writeText($(b.dataset.copy).textContent).then(()=>{b.textContent='Copied';setTimeout(()=>b.textContent='Copy',1500);},()=>msg('Select the text and copy it by hand.',true));}
  else if(b.dataset.pane){const bar=b.parentElement;for(const x of bar.querySelectorAll('[role=tab]')){x.setAttribute('aria-selected',String(x===b));$(x.dataset.pane).hidden=x!==b;}}});
 return {open(){for(const w of document.querySelectorAll('.wizard'))w.hidden=true;root.hidden=false;show(1);},show,get step(){return step;}};}

// ---------------------------------------------------------------- Portainer
let pinned=null,tested=false;
const PW=wizard($('pw'),{onStep(n){if(n===3)fillCli();if(n===4){tested=false;$('pw-save').disabled=true;}}});
function cleanUrl(){let v=$('pw-url').value.trim().replace(/\/+$/,'');if(v&&!/^[a-z]+:\/\//i.test(v))v='https://'+v;try{const u=new URL(v);return u.protocol==='https:'&&!u.username&&(u.pathname==='/'||u.pathname==='')&&!u.search?u.origin:null;}catch(e){return null;}}
$('pw-url-next').addEventListener('click',e=>{const u=cleanUrl();if(!u){e.stopImmediatePropagation();msg('Enter an https:// address with only host and port, for example https://portainer.example.com:9443',true);return;}msg('');$('pw-url').value=u;$('pw-link').href=u;$('pw-link').textContent=u;},true);
$('pw-token-next').addEventListener('click',e=>{if($('pw-token').value.trim().length<10){e.stopImmediatePropagation();msg('Paste the access token first.',true);}else msg('');},true);
$('pw-show').addEventListener('click',()=>{const i=$('pw-token');i.type=i.type==='password'?'text':'password';$('pw-show').textContent=i.type==='password'?'Show':'Hide';});
function fillCli(){const u=cleanUrl()||'https://portainer.example.com:9443';
 $('pw-cli-code').textContent=
`P='${u}'
read -rp 'Portainer user: ' U; read -rsp 'Password: ' PW; echo
J=$(python3 -c 'import json,sys;print(json.dumps({"username":sys.argv[1],"password":sys.argv[2]}))' "$U" "$PW")
JWT=$(curl -sk -X POST "$P/api/auth" -H 'Content-Type: application/json' -d "$J" | python3 -c 'import json,sys;print(json.load(sys.stdin)["jwt"])')
ID=$(curl -sk "$P/api/users/me" -H "Authorization: Bearer $JWT" | python3 -c 'import json,sys;print(json.load(sys.stdin)["Id"])')
B=$(python3 -c 'import json,sys;print(json.dumps({"description":"HyperX RMM","password":sys.argv[1]}))' "$PW")
curl -sk -X POST "$P/api/users/$ID/tokens" -H "Authorization: Bearer $JWT" -H 'Content-Type: application/json' -d "$B" | python3 -c 'import json,sys;print(json.load(sys.stdin)["rawAPIKey"])'
unset PW J B JWT`;}
function body(){return {url:cleanUrl(),token:$('pw-token').value.trim(),pin:pinned};}
function showInventory(box,d){const inv=d.inventory;box.replaceChildren();const r=el('div','result ok');
 r.append(el('h3','','Connected to Portainer '+inv.version),el('p','small',`Signed in as ${inv.user}${inv.admin?' (administrator)':''}. ${inv.environments.length} Docker environment(s), ${inv.stacks.length} Compose stack(s).`));
 if(!inv.admin)r.append(el('p','small warn-text','This token does not belong to an administrator. Stacks that the user has no access to are not listed and cannot be stopped.'));
 if(inv.environments.length)r.append(table(['Environment','Type','Stacks'],inv.environments.map(e=>[e.name+(e.up?'':' (down)'),e.type,inv.stacks.filter(s=>s.environment===e.id).map(s=>s.name+(s.running?'':' (stopped)')).join(', ')||'none'])));
 else r.append(el('p','small warn-text','Portainer lists no Docker environments for this user.'));
 if(d.pin)r.append(el('p','small muted','Certificate trusted by its fingerprint.'));box.append(r);}
function showCert(c,mismatch){const box=$('pw-cert');box.hidden=false;box.replaceChildren();const r=el('div','result');
 r.append(el('h3','',mismatch?'The certificate changed':'Portainer uses a certificate that is not publicly trusted'),
  el('p','small','That is normal for Portainer\'s own self-signed certificate or an internal CA. Check that this is really your Portainer before trusting it: compare the SHA-256 fingerprint below with the one you see yourself.'));
 const dl=el('div','small');for(const [k,v] of [['Subject',c.subject],['Issuer',c.issuer],['Expires',c.notafter]])if(v)dl.append(el('div','',k+': '+v));
 r.append(dl,el('p','fpr',c.sha256.match(/../g).join(':').toUpperCase()));
 const how=el('details');how.append(el('summary','','How to see the fingerprint yourself'));
 const ul=el('ul','howto');ul.append(el('li','','Browser: open Portainer, click the padlock or the "Not secure" warning in the address bar → Certificate → Details, and read "SHA-256 fingerprint".'));
 const li=el('li','','Terminal (from any computer that reaches Portainer):');const pre=el('pre','',`openssl s_client -connect ${new URL(cleanUrl()).host.includes(':')?new URL(cleanUrl()).host:new URL(cleanUrl()).host+':443'} </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256`);const code=el('div','code');code.append(pre);li.append(code);ul.append(li);how.append(ul);r.append(how);
 const lab=el('label','check-label'),cb=el('input');cb.type='checkbox';cb.addEventListener('change',()=>{pinned=cb.checked?c.sha256:null;});lab.append(cb,' I compared the fingerprint. Trust this certificate for Portainer.');r.append(lab);
 const again=el('button','','Test again with this certificate');again.type='button';again.addEventListener('click',()=>{if(!pinned){msg('Tick the box first, after comparing the fingerprint.',true);return;}test(again);});r.append(el('div','row'),again);box.append(r);}
async function test(btn){await guard(btn,async()=>{msg('');$('pw-result').replaceChildren();$('pw-save').disabled=true;
 try{const d=await api('portainer/test',body());$('pw-cert').hidden=true;showInventory($('pw-result'),d);tested=true;$('pw-save').disabled=false;}
 catch(e){if(e.data?.certificate){showCert(e.data.certificate,/different certificate/.test(e.message));}else{const r=el('div','result bad');r.append(el('h3','','Not connected'),el('p','',e.message),hint(e.message));$('pw-result').replaceChildren(r);}}});}
function hint(t){const h=el('ul','hints');const add=x=>h.append(el('li','',x));
 if(/name not found/.test(t))add('The RMM server cannot resolve this name. Use the IP address, or add the name to your DNS.');
 if(/connection refused|timed out|no route/.test(t))add('Check that Portainer runs, that the port is right (9443 by default) and that a firewall allows the RMM server to reach it.');
 if(/access token|HTTP 401|HTTP 403/.test(t))add('Create a new access token (step 3) and paste it again. Copy the whole token, without spaces.');
 if(/HTTP 404|not JSON|Portainer 2/.test(t))add('This address answers, but not as Portainer 2.x. Check the port, or the reverse proxy\'s address.');
 if(/TLS/.test(t))add('Portainer must answer HTTPS on this port. Port 9000 is plain HTTP, so use 9443.');return h;}
$('pw-test').addEventListener('click',()=>{pinned=null;test($('pw-test'));});
$('pw-save').addEventListener('click',()=>guard($('pw-save'),async()=>{if(!tested)return;await api('portainer/save',body());$('pw').hidden=true;$('pw-token').value='';msg('Portainer connected. Patching actions can now use the Portainer steps.');await load();}));
$('portainer-open').addEventListener('click',()=>{pinned=null;tested=false;$('pw-result').replaceChildren();$('pw-cert').hidden=true;if(S?.portainer?.url)$('pw-url').value=S.portainer.url;PW.open();});
$('portainer-refresh').addEventListener('click',()=>guard($('portainer-refresh'),async()=>{await api('portainer/refresh',{});msg('Stacks read again from Portainer.');await load();}));
$('portainer-remove').addEventListener('click',()=>{if(confirm('Disconnect Portainer? The access token is deleted from the RMM server. Delete it in Portainer too (My account → Access tokens).'))guard($('portainer-remove'),async()=>{await api('portainer/remove',{});msg('Portainer disconnected.');await load();});});

// ---------------------------------------------------------------- Docker hosts
let checked=null;
const DW=wizard($('dw'),{onStep(n){if(n===2)fillHosts();if(n===3){checked=null;$('dw-save').disabled=true;$('dw-result').replaceChildren();$('dw-name').textContent=$('dw-host').value;}}});
function fillHosts(){const sel=$('dw-host'),have=S.docker.hosts||{};const list=S.agents.filter(a=>!have[a.name]);
 sel.replaceChildren(...list.map(a=>{const o=el('option','',a.name);o.value=a.name;return o;}));
 $('dw-host-note').textContent=list.length?'Only enrolled Linux agents are listed'+(Object.keys(have).length?'; devices that are already Docker hosts are left out.':'.'):'No Linux agents to add. Enroll the Docker host first (All Agents → Add an agent), wait until it reports, then open this wizard again.';
 $('dw-host-next').disabled=!list.length;}
$('dw-test').addEventListener('click',()=>guard($('dw-test'),async()=>{const host=$('dw-host').value;$('dw-result').replaceChildren();$('dw-save').disabled=true;
 try{const d=await api('docker/check',{host});checked=host;const r=el('div','result ok'),run=d.containers.filter(c=>c.state==='running').length;
  r.append(el('h3','','Docker '+d.version+' on '+host),el('p','small',(d.compose?'Docker Compose '+d.compose+'. ':'No Docker Compose plugin: projects cannot be chosen, single containers can. ')+`${d.containers.length} container(s), ${run} running.`));
  if(d.containers.length)r.append(table(['Container','State','Image','Compose project'],d.containers.map(c=>[c.name,c.state,c.image,c.project||'—'])));
  $('dw-result').append(r);$('dw-save').disabled=false;}
 catch(e){const r=el('div','result bad');r.append(el('h3','','Docker check failed on '+host),el('p','',e.message));const h=el('ul','hints');
  if(/not installed/.test(e.message))h.append(el('li','','Install Docker on the device (step 1, CLI tab), then check again.'));
  if(/does not answer/.test(e.message))h.append(el('li','','Start Docker on the device: systemctl enable --now docker'));
  if(/trust|SSH|reach|Offline|not ready/i.test(e.message))h.append(el('li','','Remote access to the device is not ready yet. Wait a few minutes after enrolling, or check that the device is online. Its Linux terminal must work.'));
  r.append(h);$('dw-result').append(r);}}));
$('dw-save').addEventListener('click',()=>guard($('dw-save'),async()=>{if(!checked)return;await api('docker/add',{host:checked});$('dw').hidden=true;msg(checked+' added as a Docker host. Patching actions can now stop and start its containers.');await load();}));
$('docker-open').addEventListener('click',()=>{if(!S)return;DW.open();});
load();
