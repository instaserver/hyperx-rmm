/* HX ONBOARDING 1.0: Workspace › Getting started (#onboarding), the first-run checklist of a new installation.
 * It walks through clients, agents, alerts and backups, then security and integrations. Steps tick themselves from what
 * is already configured, read through the APIs the other pages use (nothing here changes devices or settings):
 *   /api/clients, /api/agent-fleet, /api/policies, /api/status, /api/certificate, /auth/api/users,
 *   /updates/api/notifications, /updates/api/backup, /updates/command/file-backup/api/state.
 * GET/POST /api/onboarding (hxonboarding.py) keeps what people decided for the whole server: a skipped step, a step
 * ticked by hand, whether the guide is hidden. While the guide is open the sidebar link sits under Dashboard with the
 * number of steps left and the dashboard shows one line that leads here; once it is finished or hidden, the link moves
 * to the end of Administration. Everything is built as text nodes. */
(()=>{'use strict';
const $=id=>document.getElementById(id);
function h(tag,attrs,...kids){const e=document.createElement(tag);for(const [k,v] of Object.entries(attrs||{})){if(v===undefined||v===null||v===false)continue;if(k==='text')e.textContent=v;else if(k==='class')e.className=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else e.setAttribute(k,v===true?'':v);}
 for(const k of kids.flat())if(k!==null&&k!==undefined&&k!==false)e.append(k instanceof Node?k:document.createTextNode(String(k)));return e;}
const plural=(n,w)=>`${n} ${w}${n===1?'':'s'}`;
const CHANNELS={smtp:'E-mail',teams:'Microsoft Teams',ntfy:'ntfy',gotify:'Gotify',discord:'Discord',slack:'Slack',webhook:'Webhook',webpush:'Browser push'};
let D={},S=null,loadedAt=0,busy=false,msg='',saving=false;
const onPage=()=>location.hash==='#onboarding';
const onDash=()=>location.hash===''||location.hash==='#overview';
const ro=()=>!S||S.can_edit!==true||(typeof window.hxReadOnly==='function'&&window.hxReadOnly()===true);

async function get(url,headers){
 try{const r=await fetch(url,{credentials:'same-origin',cache:'no-store',headers:headers||{},signal:AbortSignal.timeout(10000)});return r.ok?await r.json():null;}catch(e){return null;}
}
async function load(force){
 if(busy||document.hidden)return;if(!force&&Date.now()-loadedAt<20000)return;busy=true;
 try{
  const up={'X-HX-Update':'1'};
  const [state,fleet,clients,status,cert,users,notify,policies,backup,files]=await Promise.all([
   get('/api/onboarding'),get('/api/agent-fleet'),get('/api/clients'),get('/api/status'),get('/api/certificate'),get('/auth/api/users'),
   get('/updates/api/notifications',up),get('/api/policies'),get('/updates/api/backup',up),get('/updates/command/file-backup/api/state',{'X-HX-FileBackup':'1'})]);
  if(state&&Array.isArray(state.steps_order))S=state;
  D={fleet:fleet?.schema===1?fleet:null,clients:Array.isArray(clients?.clients)?clients:null,status,cert:typeof cert?.pinned==='boolean'?cert:null,
     users:Array.isArray(users?.users)?users.users:null,notify:notify?.channels?notify:null,policies:Array.isArray(policies?.policies)?policies:null,
     backup:backup?.settings?backup:null,files:Array.isArray(files?.targets)?files:null};
  loadedAt=Date.now();render();
 }finally{busy=false;}
}

// ------------------------------------------------------------------------------------------------ the steps
// Each step: id, title, what it is for, whether the server already sees it done (true/false, or null when it cannot
// tell, e.g. the role may not read that page), a detail line and the page that does it.
function sections(){
 const f=D.fleet,c=D.clients,enrolled=f?Number(f.counts?.enrolled)||0:null,deploy=f?.release?.deployment_enabled===true;
 const others=c?c.clients.filter(x=>x.id!==c.default):null,moved=c?Object.values(c.devices||{}).filter(v=>v.client!==c.default).length:null;
 const chans=D.notify?Object.entries(D.notify.channels).filter(([,v])=>v&&v.enabled).map(([k])=>CHANNELS[k]||k):null;
 const pols=D.policies?D.policies.policies.length:null,b=D.backup,copies=b?Object.keys(b.settings.targets||{}):null;
 const plans=D.files?(D.files.plans||[]).length+(D.files.image_plans||[]).length:null,stores=D.files?D.files.targets.length:null;
 const admins=D.users?D.users.filter(u=>u.enabled&&u.role==='admin').length:null,ints=D.status?.integrations||null;
 const connected=ints?[ints.proxmox&&'Proxmox',ints.synology&&'Synology',ints.mirror&&'Package mirror',ints.portainer&&'Portainer',ints.ups&&'UPS'].filter(Boolean):null;
 const first=f?(f.agents||[]).find(a=>/^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/.test(String(a.name||''))&&(a.kind==='windows'||a.kind==='linux')):null;
 const deviceLink=first?`#device/${encodeURIComponent(first.name)}/${first.kind==='windows'?'agents-windows':'agents-linux'}`:'#agents';
 return [
  {key:'clients',title:'Clients',about:'Who the devices belong to.',steps:[
   {id:'clients',title:'Create your first client',optional:true,href:'#clients',go:'Clients & sites',
    text:'A client is a customer or a department, and a site is one of its locations. Roles limited to a client see only its devices. One customer only? Skip this: every device stays with the Default client.',
    done:others===null?null:others.length>0,detail:others&&others.length?plural(others.length,'client')+': '+others.slice(0,4).map(x=>x.name).join(', ')+(others.length>4?' …':''):''}]},
  {key:'agents',title:'Agents',about:'Bring your Windows and Linux computers in.',steps:[
   {id:'agent',title:'Install your first agent',href:'#enroll',go:deploy?'Add an agent':'Turn on enrollment',
    text:deploy?'Run one command on a Windows or Linux computer. It enrolls itself and starts reporting within a minute.':'Turn on agent enrollment, then run one command on a Windows or Linux computer.',
    done:enrolled===null?null:enrolled>0,detail:enrolled?plural(enrolled,'agent')+' enrolled.':''},
   {id:'assign',title:'Put devices under their clients',optional:true,href:'#clients',go:'Move devices',
    text:'Move each device (or a whole device group) to its client and site, so reports, alerts and the client portal show the right devices.',
    done:moved===null?null:moved>0,detail:moved?plural(moved,'device')+' assigned to a client.':enrolled===0?'Waits for the first agent.':'',
    auto:S?.steps?.clients?.state==='skipped'?'Not needed: the Clients step was skipped.':''}]},
  {key:'alerts',title:'Alerts',about:'Make sure someone hears about problems.',steps:[
   {id:'notify',title:'Choose where alerts go',href:'#notifications',go:'Notifications',
    text:'Turn on at least one channel: e-mail, Microsoft Teams, Slack, Discord, ntfy, Gotify, a webhook or browser push. Without one, alerts only show on the dashboard.',
    done:chans===null?null:chans.length>0,detail:chans&&chans.length?'On: '+chans.join(', ')+'.':''},
   {id:'thresholds',title:'Review alert rules and thresholds',href:'#policies',go:'Policies',manual:true,
    text:'The defaults suit most networks. Settings › Warnings & thresholds changes them for every device; a policy changes them for one client, site or group and picks who is notified.',
    done:pols===null?null:pols>0,detail:pols?pols+(pols===1?' policy':' policies')+' set up.':''}]},
  {key:'backups',title:'Backups',about:'Protect this server and the devices it manages.',steps:[
   {id:'server-backup',title:'Copy the server backup off this server',href:'#backups',go:'Server backups',
    text:'HyperX RMM backs up its own settings, keys and databases every night. Add a copy target (S3, a Synology NAS or a Proxmox Backup Server) so a lost disk does not take the backups with it.',
    done:copies===null?null:b.settings.enabled===true&&copies.length>0,
    detail:b?(b.settings.enabled===false?'The nightly backup is turned off. ':'')+(copies.length?'Copied to '+copies.length+' target'+(copies.length===1?'':'s')+'. ':'')+(b.health?.message||''):''},
   {id:'device-backup',title:'Back up your devices',optional:true,href:plans?'#device-backups':deviceLink,go:plans?'Device backups':first?'Open '+first.name:'All devices',
    text:'Open a device and use its Backup tab: add a storage target (S3 or Proxmox Backup Server) once, then a file backup or full-machine image plan for each device. Backups › Device backups lists every plan.',
    done:plans===null?null:plans>0,detail:plans?plural(plans,'backup plan')+'.':stores?plural(stores,'storage target')+' ready; no plan yet.':''}]},
  {key:'security',title:'Security and integrations',about:'Recommended before you rely on it every day.',steps:[
   {id:'admin',title:'Add a second administrator',href:'#users',go:'Users & roles',
    text:'A second administrator keeps you from being locked out if the phone with your authenticator app is lost.',
    done:admins===null?null:admins>1,detail:admins?plural(admins,'administrator')+'.':''},
   {id:'certificate',title:'Use a trusted certificate',href:'https://github.com/instaserver/hyperx-rmm/blob/main/docs/CERTIFICATES.md',go:'Step-by-step guide',external:true,
    text:'Nginx Proxy Manager can get a Let\'s Encrypt certificate (HTTP or Cloudflare DNS validation) or use your own. Agents follow the change by themselves.',
    done:D.cert?!D.cert.pinned:null,detail:D.cert&&!D.cert.pinned?'The HyperX RMM address has a publicly trusted certificate.':''},
   {id:'integrations',title:'Connect integrations',optional:true,href:'#integrations',go:'Integrations',
    text:'All optional, each with a wizard: Proxmox, Hyper-V, VMware, Portainer and Docker, Synology and TrueNAS, firewalls, a UPS, Microsoft 365 and more.',
    done:connected===null?null:connected.length>0,detail:connected&&connected.length?connected.join(', ')+' connected.':''}]},
 ];
}
// done (seen configured, or ticked by hand), skipped, unknown (cannot tell) or todo
function stateOf(st){
 const saved=S?.steps?.[st.id];
 if(st.done===true)return 'done';
 if(st.auto)return 'skipped';
 if(saved?.state==='skipped')return 'skipped';
 if(saved?.state==='done'&&st.manual)return 'done';
 return st.done===null?'unknown':'todo';
}
function summary(){
 const all=sections().flatMap(s=>s.steps.map(st=>({...st,state:stateOf(st)})));
 const left=all.filter(s=>s.state==='todo'||s.state==='unknown');
 return {all,left,done:all.length-left.length,next:left.find(s=>!s.optional)||left[0]||null};
}

// ------------------------------------------------------------------------------------------------ changes
async function post(body){
 if(saving)return;saving=true;msg='';render();
 try{const r=await fetch('/api/onboarding',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-HX-Onboarding':'1'},body:JSON.stringify(body)});
  let j={};try{j=await r.json();}catch(e){/* not JSON */}
  if(!r.ok)msg=j.error||('Could not save ('+r.status+')');else S={...S,...j};
 }catch(e){msg='Could not reach HyperX RMM. Try again.';}
 finally{saving=false;render();}
}

// ------------------------------------------------------------------------------------------------ drawing
function stepRow(st){
 const state=stateOf(st),saved=S?.steps?.[st.id],can=!ro()&&!saving;
 const mark=h('span',{class:'ob-mark','aria-hidden':'true',text:state==='done'?'✓':state==='skipped'?'–':''});
 const tag=state==='done'?(saved?.state==='done'&&st.done!==true?'Done by hand':'Done'):state==='skipped'?'Skipped':state==='unknown'?'Cannot check':st.optional?'Optional':'To do';
 const main=h('div',{class:'ob-main'},h('b',{text:st.title}),h('p',{text:st.text}),
  st.auto?h('small',{text:st.auto}):st.detail?h('small',{text:st.detail}):null,
  saved&&state!=='todo'&&!st.auto&&saved.by?h('small',{class:'ob-who',text:(saved.state==='skipped'?'Skipped by ':'Ticked by ')+saved.by.split(' @ ')[0]+(saved.at?' on '+new Date(saved.at*1000).toLocaleDateString():'')}):null);
 const acts=h('div',{class:'ob-actions'});
 if(state!=='done'||st.done!==true){
  const a=h('a',{class:'button'+(state==='todo'||state==='unknown'?'':' secondary'),href:st.href,text:st.go});
  if(st.external){a.target='_blank';a.rel='noopener';}
  if(state!=='skipped')acts.append(a);
 }
 if(can&&!st.auto){
  if(state==='skipped'||saved?.state==='done'&&st.done!==true)acts.append(h('button',{class:'button secondary',type:'button',text:'Undo',onclick:()=>post({action:'undo',step:st.id})}));
  else if(state!=='done'){
   if(st.manual)acts.append(h('button',{class:'button secondary',type:'button',text:'Mark as done',onclick:()=>post({action:'done',step:st.id})}));
   if(!(S?.required||[]).includes(st.id))acts.append(h('button',{class:'button secondary',type:'button',text:'Skip',onclick:()=>post({action:'skip',step:st.id})}));
  }
 }
 return h('li',{class:'ob-step','data-state':state,id:'ob-step-'+st.id},mark,main,h('span',{class:'ob-tag',text:tag}),acts);
}
function renderPage(){
 const root=$('ob-root'),live=$('ob-live');if(!root)return;
 if(!loadedAt){live.textContent='Loading…';return;}
 const sum=summary(),pct=Math.round(100*sum.done/Math.max(1,sum.all.length));
 live.textContent=sum.left.length?`${sum.done} of ${sum.all.length} done`:'All done';
 const bar=h('div',{class:'panel ob-progress'},
  h('div',{class:'ob-progress-row'},
   h('div',{class:'ob-progress-text'},h('strong',{text:sum.left.length?`${sum.done} of ${sum.all.length} steps done`:'Every step is done or skipped'}),
    h('span',{text:sum.next?'Next: '+sum.next.title+'.':S?.hidden?'The guide is hidden from the dashboard.':'You can hide this guide; it stays under Administration.'})),
   h('div',{class:'ob-actions'},
    sum.next?h('a',{class:'button',href:'#ob-step-'+sum.next.id,text:'Go to next step',onclick:e=>{e.preventDefault();const t=$('ob-step-'+sum.next.id);t?.scrollIntoView({block:'center',behavior:'smooth'});t?.querySelector('a,button')?.focus({preventScroll:true});}}):null,
    !ro()&&!saving?(S?.hidden?h('button',{class:'button secondary',type:'button',text:'Show on dashboard',onclick:()=>post({action:'show'})}):h('button',{class:'button secondary',type:'button',text:'Hide this guide',onclick:()=>post({action:'hide'})})):null)),
  h('div',{class:'ob-track',role:'progressbar','aria-valuemin':'0','aria-valuemax':String(sum.all.length),'aria-valuenow':String(sum.done),'aria-label':'Setup progress'},h('div',{class:'ob-fill',style:`width:${pct}%`})),
  msg?h('p',{class:'notice critical',role:'alert',text:msg}):null,
  ro()?h('p',{class:'ob-note',text:'Your role can see this checklist but not skip or hide steps. An administrator can.'}):null);
 const list=sections().map((s,i)=>h('section',{class:'ob-section','aria-labelledby':'ob-h-'+s.key},
  h('div',{class:'sectionhead'},h('h2',{id:'ob-h-'+s.key,text:`${i+1} · ${s.title}`}),h('span',{text:s.about})),
  h('ol',{class:'ob-steps'},s.steps.map(stepRow))));
 root.replaceChildren(bar,...list);
}
function renderDash(sum){
 const box=$('hx-start');if(!box)return;
 const show=!!S&&!S.hidden&&sum.left.length>0&&!(typeof window.hxReadOnly==='function'&&window.hxReadOnly()===true);
 box.hidden=!show;if(!show){box.replaceChildren();return;}
 const enrolled=Number(D.fleet?.counts?.enrolled)||0;
 box.replaceChildren(h('div',{class:'ob-dash-text'},h('b',{text:enrolled?'Finish setting up HyperX RMM':'Welcome to HyperX RMM'}),
   h('span',{text:`${sum.done} of ${sum.all.length} setup steps done.`+(sum.next?' Next: '+sum.next.title+'.':'')})),
  h('div',{class:'ob-dash-track','aria-hidden':'true'},h('div',{class:'ob-fill',style:`width:${Math.round(100*sum.done/Math.max(1,sum.all.length))}%`})),
  h('a',{class:'button',href:'#onboarding',text:'Continue setup'}));
}
function placeLink(sum){
 // Open guide: under Dashboard, with the steps left. Finished or hidden: last item of Administration.
 const a=document.querySelector('#hx-sidebar a[data-tab="onboarding"]'),badge=$('hx-ob-badge');if(!a)return;
 const open=!!S&&!S.hidden&&sum.left.length>0;
 if(badge){badge.hidden=!open;badge.textContent=open?String(sum.left.length):'';badge.title=open?plural(sum.left.length,'setup step')+' left':'';}
 const admin=document.querySelector('#hx-sidebar .hx-nav-group[data-group="admin"] .hx-group-content>div');
 const dash=document.querySelector('#hx-sidebar a[data-tab="overview"]');
 let moved=false;
 if(!open&&admin&&a.parentElement!==admin){admin.append(a);moved=true;}
 else if(open&&dash&&a.previousElementSibling!==dash){dash.after(a);moved=true;}
 if(moved&&onPage())window.dispatchEvent(new HashChangeEvent('hashchange'));   // the breadcrumb follows the link's new group
}
function render(){
 const fleet=D.fleet;if(fleet)document.body.classList.toggle('hx-no-agents',!(Number(fleet.counts?.enrolled)>0));
 if(!loadedAt)return;
 const sum=summary();placeLink(sum);renderDash(sum);if(onPage())renderPage();
}
function tick(){if(onPage()||onDash())load(false);}
window.addEventListener('hashchange',()=>{if(onPage()){renderPage();load(true);}else if(onDash())load(false);});
window.addEventListener('hx-role',render);
document.addEventListener('visibilitychange',tick);
load(true);setInterval(tick,30000);
})();
