// HX CLOUDFLARE TUNNEL 1.0 — Integrations › Cloudflare Tunnel: reach HyperX RMM from the internet, optionally behind
// Cloudflare Access. Update Center (root) makes the change (hxtunnel.py). Everything from the server is rendered as text.
(()=>{'use strict';
const page=document.getElementById('int-cloudflare');if(!page)return;
const body=document.getElementById('cft-body'),tag=document.getElementById('cft-state');
const API='/updates/api/tunnel',H={'X-HX-Update':'1'};
let S=null,timer=null,editing=false,confirmOff=false;
function el(t,c,x){const e=document.createElement(t);if(c)e.className=c;if(x!=null)e.textContent=x;return e;}
function when(s){return s?new Date(s*1000).toLocaleString():'—';}
function copyBox(label,value){
  const box=el('div','pxw-cmdbox'),head=el('div','pxw-cmdhead'),b=el('button','button secondary pxw-copy','Copy');b.type='button';
  b.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(value);b.textContent='Copied';}catch{b.textContent='Select and copy';}setTimeout(()=>b.textContent='Copy',1800);});
  head.append(el('span','',label),b);box.append(head,el('pre','pxw-cmd',value));return box;}
function facts(rows){const d=el('dl','pxw-facts');for(const[k,v]of rows){d.append(el('dt','',k),el('dd','',v));}return d;}
function steps(items){const o=el('ol','pxw-steps');for(const i of items){const li=el('li');if(Array.isArray(i))li.append(...i.map(x=>typeof x==='string'?document.createTextNode(x):x));else li.textContent=i;o.append(li);}return o;}
function b(t){return el('b','',t);}
async function call(method,data){
  const r=await fetch(API,{method,headers:method==='POST'?{...H,'Content-Type':'application/json'}:H,cache:'no-store',credentials:'same-origin',body:data?JSON.stringify(data):undefined});
  const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Update Center refused the request');return d;}
function running(){const j=S&&S.job;return !!j&&(j.state==='queued'||j.state==='running');}
function state(){
  const s=S.status;
  if(running())return['Changing…','pxw-busy'];
  if(!s.enabled)return['Off','pxw-muted'];
  if(s.connected)return['Connected','pxw-good'];
  return[s.service==='active'?'Connecting':'Not connected','pxw-bad'];}
function jobLine(){
  const j=S.job;if(!j)return null;
  const done=(j.steps||[]).join(' · ');
  if(running())return el('p','pxw-p pxw-busy',(j.action==='disable'?'Turning the tunnel off… ':'Setting up the tunnel… ')+done);
  if(j.state==='failed')return el('p','pxw-p pxw-bad','The last change failed: '+(j.error||'unknown error')+(j.action==='setup'?' Nothing outside the tunnel changed.':''));
  if(j.state==='done'&&Date.now()/1000-(j.finished||0)<900)return el('p','pxw-p pxw-good',j.action==='disable'?'The tunnel is off. HyperX RMM answers only the administrator networks again.':'Done. Open https://'+S.host+' from outside your network'+(S.status.access===false?' and sign in to HyperX RMM.':': Cloudflare Access asks you to sign in first, then HyperX RMM.'));
  return null;}
function statusPanel(){
  const s=S.status,p=el('div','panel hx-content-panel pxw-card'),h=el('div','pxw-cardhead'),[t,c]=state();
  h.append(el('h2','','Tunnel'),el('span','pxw-pill '+c,t));p.append(h);
  p.append(facts([['Internet address',s.enabled?'https://'+S.host:'Not published'],['Who reaches the sign-in pages',!s.enabled?'—':s.access===false?'Everyone (HyperX RMM sign-in only)':'People Cloudflare Access lets in ('+s.team+'.cloudflareaccess.com)'],
    ['Client portal',!s.enabled?'—':s.access===false||s.portal_open?'Everyone (portal sign-in)':'Behind Cloudflare Access too'],
    ['On since',when(s.since)],['Access signing keys',s.access===false||!s.enabled?'Not used':s.keys_fetched?'Refreshed '+when(s.keys_fetched):'—'],['cloudflared',s.cloudflared||'Not installed yet']]));
  const j=jobLine();if(j)p.append(j);
  if(s.enabled&&!s.connected&&!running())p.append(el('p','pxw-p pxw-warn','cloudflared runs but has no connection to Cloudflare. Check the tunnel token and that the server may reach the internet on port 7844 (journalctl -u hyperx-rmm-tunnel).'));
  if(S.through_tunnel){p.append(el('p','pxw-p pxw-note','You opened HyperX RMM through the tunnel. To change or turn off the tunnel, use a computer on an administrator network, or hyperx-rmm-tunnel on the server.'));return p;}
  const a=el('div','pxw-actions');
  if(s.enabled&&!editing){
    const ch=el('button','button secondary','Change settings');ch.type='button';ch.disabled=running();ch.addEventListener('click',()=>{editing=true;draw();});a.append(ch);
    const off=el('button','button secondary pxw-danger',confirmOff?'Turn off now':'Turn off the tunnel');off.type='button';off.disabled=running();
    off.addEventListener('click',()=>{if(!confirmOff){confirmOff=true;draw();return;}confirmOff=false;start({action:'disable'});});a.append(off);
    if(confirmOff)a.append(el('span','pxw-note','HyperX RMM will answer only the administrator networks again, and the saved token is deleted.'));}
  if(a.childNodes.length)p.append(a);return p;}
function wizard(){
  const s=S.status,host=S.host,w=el('div','panel hx-content-panel pxw-card pxw-wizard');
  let access=s.enabled?s.access!==false:false;
  w.append(el('h2','',s.enabled?'Change the tunnel':'Set up Cloudflare Tunnel'));
  w.append(el('p','pxw-p','The tunnel lets you open the dashboard and the client portal from anywhere, without opening a port on your router. cloudflared on this server keeps an outbound connection to Cloudflare, and Cloudflare forwards visitors through it.'));
  w.append(el('h3','','Before you start'));
  const ul=el('ul','pxw-list');
  for(const t of['A domain whose DNS is at Cloudflare, and a Cloudflare Zero Trust account (the free plan is enough).',
    'Long, unique passwords for every account. HyperX RMM already asks local and Active Directory accounts for two-factor or a passkey; if you use single sign-on, require MFA at your identity provider.',
    'Agents do not use the tunnel. They keep their SSH connection to '+host+' on port 22. Devices outside your network need port 22 forwarded to this server, a VPN, or an agent relay.'])ul.append(el('li','',t));
  w.append(ul);
  w.append(el('h3','','1. Create the tunnel in Cloudflare'));
  w.append(steps([['Open ',b('Zero Trust › Networks › Tunnels'),' and choose ',b('Create a tunnel'),' › ',b('Cloudflared'),'. Name it, for example hyperx-rmm.'],
    ['Under ',b('Install and run a connector'),', copy the command that ends in a long token. You do not need to run it: HyperX RMM installs and runs cloudflared itself (a cloudflared service installed by hand is switched off).']]));
  w.append(el('h3','','2. Publish this server through it'));
  w.append(el('p','pxw-p','On the tunnel\'s Public Hostname tab, add a public hostname with these values. The name must be the one of your HyperX RMM URL; your internal DNS can keep pointing it at the server\'s LAN address.'));
  w.append(copyBox('Hostname (subdomain and domain)',host),copyBox('Service','HTTPS  127.0.0.1:443'),copyBox('Additional application settings › TLS › Origin Server Name',host));
  w.append(el('p','pxw-p pxw-note','Use 127.0.0.1, not localhost. While the URL still uses the installer\'s self-signed certificate, also turn on No TLS Verify (the connection stays on this server).'));
  w.append(el('h3','','3. Choose who reaches the sign-in pages'));
  const mode=el('div','cft-choices');
  const radio=(value,label,hint)=>{const l=el('label','cft-choice'),r=el('input');r.type='radio';r.name='cft-access';r.checked=access===value;
    r.addEventListener('change',()=>{access=value;accessSteps.hidden=!value;accessFields.hidden=!value;});const sp=el('span');sp.append(b(label),el('small','pxw-note',hint));l.append(r,sp);return l;};
  mode.append(radio(false,'Everyone on the internet','The dashboard and the client portal open for anyone; the HyperX RMM sign-in, with two-factor or a passkey, protects them.'),
    radio(true,'Only people Cloudflare Access lets in','Cloudflare signs every visitor in first, and HyperX RMM checks that sign-in on every request. Safer: attackers never reach your sign-in page.'));
  w.append(mode);
  const accessSteps=el('div');accessSteps.hidden=!access;
  accessSteps.append(steps([['Open ',b('Zero Trust › Access › Applications'),', choose ',b('Add an application'),' › ',b('Self-hosted'),' and enter the same hostname, '+host+'.'],
    ['Add a policy with the action ',b('Allow'),' for your administrators only (their e-mail addresses or a group).'],
    ['Copy the application\'s ',b('Application Audience (AUD) tag'),' from its overview, and your ',b('team name'),' (the first part of your-team.cloudflareaccess.com).'],
    ['Only if customers should reach the client portal without a Cloudflare Access sign-in: add a second application for '+host+' with the path portal/ and a policy with the action ',b('Bypass'),' for Everyone, and tick the box below.']]));
  w.append(accessSteps);
  w.append(el('h3','','4. Turn it on'));
  const f=el('form','pxw-form');f.autocomplete='off';
  const field=(label,hint,input)=>{const l=el('label','',label);if(hint)l.append(el('small','',hint));l.append(input);return l;};
  const token=el('input');token.type='password';token.spellcheck=false;token.placeholder=s.token_saved?'Leave empty to keep the saved token':'eyJh…';
  const team=el('input');team.spellcheck=false;team.placeholder='your-team';team.value=s.team||'';
  const aud=el('input');aud.spellcheck=false;aud.placeholder='64 characters';aud.value=s.aud||'';
  const portal=el('input');portal.type='checkbox';portal.checked=!!(s.access!==false&&s.portal_open);
  const pl=el('label','cft-choice'),ps=el('span');ps.append(b('Leave the client portal open to customers'),el('small','pxw-note','Customers reach /portal/ without Cloudflare Access and sign in with their portal account.'));pl.append(portal,ps);
  const accessFields=el('div','pxw-form');accessFields.hidden=!access;
  accessFields.append(field('Zero Trust team name','From your-team.cloudflareaccess.com',team),field('Application Audience (AUD) tag','From the Access application\'s overview',aud),pl);
  f.append(field('Tunnel token','The token, or the whole "cloudflared service install …" command. It is kept on the server, readable by root only, and never shown again.',token),accessFields);
  const a=el('div','pxw-actions'),go=el('button','button',s.enabled?'Save changes':'Turn on Cloudflare Tunnel');go.type='submit';go.disabled=running();a.append(go);
  if(s.enabled){const cancel=el('button','button secondary','Cancel');cancel.type='button';cancel.addEventListener('click',()=>{editing=false;draw();});a.append(cancel);}
  const out=el('p','pxw-p');f.append(a,out);
  f.addEventListener('submit',e=>{e.preventDefault();start({action:'setup',access,token:token.value.trim(),team:team.value.trim(),aud:aud.value.trim(),portal_open:portal.checked},out,go);});
  w.append(f);return w;}
async function start(d,out,btn){
  if(btn)btn.disabled=true;if(out){out.className='pxw-p pxw-busy';out.textContent='Starting…';}
  try{const r=await call('POST',d);S.job=r.job;editing=false;draw();schedule(2000);}
  catch(e){if(btn)btn.disabled=false;if(out){out.className='pxw-p pxw-bad';out.textContent=e.message;}else{S.job={state:'failed',action:d.action,error:e.message};draw();}}}
function draw(){
  const[t]=state();tag.textContent=t;
  const parts=[statusPanel()];
  if(!S.through_tunnel&&(!S.status.enabled||editing)&&!running())parts.push(wizard());
  body.replaceChildren(...parts);}
function schedule(ms){clearTimeout(timer);timer=setTimeout(load,ms);}
async function load(){
  try{S=await call('GET');draw();if(running())schedule(2500);}
  catch(e){if(S&&running()){schedule(3000);return;}tag.textContent='Unavailable';body.replaceChildren(el('p','pxw-p pxw-bad',e.message));}}
const seen=()=>{if(location.hash==='#int-cloudflare')load();else clearTimeout(timer);};
window.addEventListener('hashchange',seen);seen();
})();
