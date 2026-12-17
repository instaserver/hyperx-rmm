// HyperX RMM getting started: shown on the overview of a new installation until the administrator hides it.
(()=>{'use strict';const box=document.getElementById('hx-start');if(!box)return;
const KEY='hx-start-hidden',body=document.body;let fleet=null,status=null,admins=0,cert=null,busy=false,sig='';
function el(tag,cls,text){const n=document.createElement(tag);if(cls)n.className=cls;if(text!==undefined)n.textContent=text;return n;}
function link(text,href,primary){const a=el('a','button'+(primary?'':' secondary'),text);a.href=href;return a;}
function guide(){const a=link('Step-by-step guide','https://github.com/instaserver/hyperx-rmm/blob/main/docs/CERTIFICATES.md');a.target='_blank';a.rel='noopener';return a;}
function hidden(){try{return localStorage.getItem(KEY)==='1';}catch{return false;}}
function setHidden(v){try{v?localStorage.setItem(KEY,'1'):localStorage.removeItem(KEY);}catch{}render();}
function step(state,title,text,action){const li=el('li','hx-start-step');li.dataset.state=state;const mark=el('span','hx-start-mark',state==='done'?'✓':state==='later'?'…':'');mark.setAttribute('aria-hidden','true');const main=el('div','hx-start-main');main.append(el('b','',title),el('p','',text));const tag=el('span','hx-start-tag',state==='done'?'Done':state==='later'?'Next update':state==='optional'?'Optional':'To do');li.append(mark,main,tag);if(action)li.append(action);return li;}
function render(){
 const c=fleet?.counts||{},enrolled=Number(c.enrolled)||0,deploy=fleet?.release?.deployment_enabled===true,pve=status?.integrations?.proxmox===true,ints=status?.integrations||{},connected=[ints.synology&&'Synology',ints.mirror&&'Package mirror',ints.portainer&&'Portainer',ints.ups&&'UPS'].filter(Boolean);
 body.classList.toggle('hx-no-agents',!(enrolled>0));
 const off=hidden(),s=JSON.stringify([off,!!fleet,enrolled,deploy,pve,connected,admins,cert]);if(s===sig)return;sig=s;
 const show=document.getElementById('hx-start-show');if(show)show.hidden=!off;
 if(off||!fleet){box.hidden=true;return;}
 const head=el('div','hx-start-head'),h=el('div');h.append(el('div','eyebrow','GETTING STARTED'),el('h2','',enrolled?'Your first agent is reporting':'Welcome to HyperX RMM'),el('p','',enrolled?'HyperX RMM is collecting data. These optional steps add more to the dashboard.':'The server is installed and you are signed in. These steps bring your first devices in. Dashboard sections appear as data arrives.'));
 const close=el('button','button secondary','Hide this guide');close.type='button';close.addEventListener('click',()=>setHidden(true));head.append(h,close);
 const ol=el('ol','hx-start-steps');
 ol.append(step('done','Install HyperX RMM','The server, Nginx Proxy Manager and your administrator account are set up. Two-factor sign-in protects the account.'));
 ol.append(enrolled?step('done','Add your first agent',`${enrolled} agent${enrolled===1?'':'s'} enrolled.`,link('View agents','#agents')):step('todo','Add your first agent',deploy?'Install the agent on a Windows or Linux computer with one command.':'Turn on agent enrollment, then install the agent on a Windows or Linux computer with one command.',link(deploy?'Add an agent':'Turn on enrollment','#enroll',true)));
 if(cert)ol.append(cert.pinned?step('optional','Use a trusted certificate','Browsers warn about the self-signed certificate. Nginx Proxy Manager can get a Let\'s Encrypt certificate (HTTP or Cloudflare DNS validation) or use your own. Agents follow the change by themselves.',guide()):step('done','Use a trusted certificate','The HyperX RMM URL has a publicly trusted certificate.'));
 ol.append(admins>1?step('done','Add another administrator',`${admins} administrators can sign in.`,link('User Management','#users')):step('optional','Add another administrator','A second account keeps you from being locked out if a phone with the authenticator app is lost.',link('User Management','#users')));
 ol.append(pve?step('done','Connect Proxmox','Proxmox VE is connected. Integrations › Proxmox adds Proxmox Backup Server or changes the token.',link('Proxmox','#int-proxmox')):step('optional','Connect Proxmox','Optional: snapshots before patching, Backup now, backup compliance, Install Agent on VMs and cluster health. One API token for Proxmox VE and one for Proxmox Backup Server.',link('Connect Proxmox','#int-proxmox')));
 ol.append(connected.length?step('done','Connect integrations',connected.join(', ')+' connected. Add more at any time.',link('Integrations','#integrations')):step('optional','Connect integrations','All optional, each with a wizard: Portainer and Docker hosts (patching actions stop containers before a restart), Synology NAS and a package mirror (storage health on the dashboard), and a UPS through Network UPS Tools (power alerts and an approved shutdown plan).',link('Integrations','#integrations')));
 box.replaceChildren(head,ol);box.hidden=false;
}
async function poll(){if(busy||document.hidden||!(location.hash===''||location.hash==='#overview'))return;busy=true;try{const [f,s,u,c]=await Promise.all(['/api/agent-fleet','/api/status','/auth/api/users','/api/certificate'].map(u=>fetch(u,{credentials:'same-origin',cache:'no-store',signal:AbortSignal.timeout(10000)}).then(r=>r.ok?r.json():null).catch(()=>null)));if(f?.schema===1)fleet=f;if(s)status=s;if(typeof c?.pinned==='boolean')cert={pinned:c.pinned};if(Array.isArray(u?.users))admins=u.users.filter(x=>x.enabled).length;render();}finally{busy=false;}}
const head=document.querySelector('#overview .pagehead');if(head){const b=el('button','button secondary hx-start-show','Getting started');b.id='hx-start-show';b.type='button';b.hidden=true;b.addEventListener('click',()=>setHidden(false));head.append(b);}
poll();setInterval(poll,30000);document.addEventListener('visibilitychange',poll);window.addEventListener('hashchange',()=>{if(location.hash===''||location.hash==='#overview')poll();});
})();
