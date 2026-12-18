/* HX RMM LAYOUT 2.1: two pages that gather what used to be spread over several menus.
 *  - Virtualization › Hosts (#hosts): every hypervisor host in one list, whatever the platform: Proxmox VE nodes (from
 *    /api/status, drawn by app.js), ESXi hosts of each connected vCenter and Hyper-V hosts that run the HyperX agent
 *    (both from HyperX Integrations, /updates/command/integrations/api/state). "Add host" is a wizard that asks for the
 *    platform and then opens that platform's own connection wizard, which stays the one place a connection is made.
 *  - Backups › Device backups (#device-backups): every file and image backup plan with its last and next run, from
 *    /updates/command/file-backup/api/state (narrowed by the server to the devices the person's role may see).
 * Read only: nothing is changed from here. Everything is rendered as text. */
(()=>{'use strict';
const $=id=>document.getElementById(id);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
const logo=slug=>{const w=el('span','hxv-logo');const s=window.hxLogo?window.hxLogo(slug):null;if(s)w.append(s);return w;};
const when=t=>typeof t==='number'&&t>0?new Intl.DateTimeFormat(undefined,{dateStyle:'medium',timeStyle:'short'}).format(new Date(t*1000)):'—';
const ago=t=>{if(!(t>0))return '—';const s=Math.max(0,Math.round(Date.now()/1000-t));return s<90?`${s}s ago`:s<5400?`${Math.round(s/60)} min ago`:s<172800?`${Math.round(s/3600)} h ago`:`${Math.round(s/86400)} days ago`;};
function status(level,label){const n=el('span','status');n.dataset.level=['healthy','warning','critical','unknown'].includes(level)?level:'unknown';n.append(el('span','dot'),el('span','',label));return n;}
function link(href,text,title){const a=el('a','',text);a.href=href;if(title)a.title=title;return a;}
function table(head,rows,empty){
 if(!rows.length)return el('div','empty',empty);
 const t=el('table'),th=el('thead'),tr=el('tr');for(const h of head)tr.append(el('th','',h));th.append(tr);const tb=el('tbody');
 for(const r of rows){const x=el('tr');if(r.level)x.dataset.level=r.level;for(const c of r.cells){const td=el('td');if(c instanceof Node)td.append(c);else td.textContent=c??'—';x.append(td);}tb.append(x);}
 t.append(th,tb);return t;
}
async function getJSON(url,headers){
 const r=await fetch(url,{cache:'no-store',credentials:'same-origin',headers:headers||{},signal:AbortSignal.timeout(10000)});
 let d={};try{d=await r.json();}catch{}
 if(r.status===401){location.replace('/auth/');throw Error('Signed out');}
 if(!r.ok)throw Object.assign(Error(d.error||`HTTP ${r.status}`),{status:r.status});return d;
}
const onPage=id=>(location.hash.slice(1)||'overview')===id;

// ================================================================ Virtualization › Hosts
const PLATFORMS=[
 {id:'proxmox',logo:'proxmox',name:'Proxmox VE',what:'Every node of a Proxmox VE cluster, with snapshots, backups and maintenance.',
  how:'One API token, made with four commands on any node. The wizard gives you the commands and checks the token\'s rights.',
  needs:['A shell on one Proxmox VE 8 or 9 node, as root','The address of the cluster (any node, port 8006)','Optional: a Proxmox Backup Server address, for backup compliance'],
  action:'Open the Proxmox VE wizard',page:'#int-proxmox'},
 {id:'vmware',logo:'vmware',name:'VMware vSphere',what:'ESXi hosts, datastores and every VM, read through vCenter.',
  how:'A read-only vCenter account. HyperX RMM reads hosts and VMs through vCenter\'s REST API and changes nothing.',
  needs:['vCenter Server 7 or 8 (a single ESXi host without vCenter has no REST API)','A vCenter account with the Read-only role, for example hx-rmm@vsphere.local','The vCenter address, for example https://vcenter.example.com'],
  action:'Open the vCenter wizard',page:'#int-vmware',frame:'/updates/command/integrations/?only=vmware&add=vmware'},
 {id:'hyperv',logo:'hyperv',name:'Microsoft Hyper-V',what:'Every VM of each Hyper-V host, reported by the HyperX agent on the host.',
  how:'Nothing to connect and no credentials: install the HyperX Windows agent on the Hyper-V host. Its VMs appear within 15 minutes.',
  needs:['Windows Server 2016 or later, or Windows 10 or 11, with the Hyper-V role','The HyperX Windows agent installed on the host (Devices › Add a device)'],
  action:'Install the agent on the host',page:'#enroll'},
];
let integ=null,integErr=null,integAt=0,wizard={open:false,step:1,platform:null};
async function loadIntegrations(force){
 if(!force&&Date.now()-integAt<60000)return;integAt=Date.now();
 try{integ=await getJSON('/updates/command/integrations/api/state',{'X-HX-Integrations':'1'});integErr=null;}
 catch(e){integErr=e.status===403?'Your role cannot read VMware and Hyper-V hosts.':'VMware and Hyper-V hosts could not be read: '+e.message;}
 drawHosts();
}
function hostRows(){
 const rows=[],px=window.hxPveHosts||{hosts:[]};
 for(const h of px.hosts||[]){
  const lv=['healthy','warning','critical'].includes(h.level)?h.level:'unknown';
  const cpu=typeof h.cpu==='number'?`CPU ${Math.round(h.cpu)}%`:null,mem=typeof h.memory==='number'?`memory ${Math.round(h.memory)}%`:null;
  rows.push({platform:'proxmox',level:lv,cells:[link(`#device/${encodeURIComponent(h.name)}/agents`,h.name,'Open '+h.name),pl('proxmox'),status(lv,h.online===false?'Offline':h.status||'Unknown'),
   [cpu,mem].filter(Boolean).join(' · ')||'—',h.pve?'Proxmox VE '+String(h.pve).replace(/^pve-manager\//,'').split('/')[0]:'Proxmox VE',ago(px.epoch)]});
 }
 for(const s of (integ?.appliances?.systems||[]).filter(x=>x.kind==='vmware')){
  const hs=s.info?.hosts||[];
  if(!hs.length)rows.push({platform:'vmware',level:s.level==='healthy'?'healthy':s.level==='critical'?'critical':'warning',cells:[link('#int-vmware',s.name),pl('vmware'),status(s.error?'critical':'unknown',s.error?'Cannot be read':'No hosts listed'),s.error||'—','vCenter '+(s.info?.version||''),ago(s.checked)]});
  for(const h of hs){
   const ok=h.state==='connected',lv=!ok?'critical':h.power==='standby'?'warning':'healthy';
   rows.push({platform:'vmware',level:lv,cells:[link('#int-vmware',h.name,'Open VMware vSphere'),pl('vmware'),status(lv,ok?(h.power==='standby'?'Standby':'Connected'):h.state.replace(/_/g,' ')||'Unknown'),
    `${h.running} of ${h.vms} VMs running`,`ESXi through ${s.name}`,ago(s.checked)]});
  }
 }
 for(const h of integ?.hyperv?.hosts||[]){
  const lv=h.stale?'warning':'healthy';
  rows.push({platform:'hyperv',level:lv,cells:[link(`#device/${encodeURIComponent(h.name)}/agents`,h.name,'Open '+h.name),pl('hyperv'),status(lv,h.stale?'Report overdue':'Reporting'),
   `${h.running} of ${h.vms} VMs running`,'HyperX agent',ago(h.sampled)]});
 }
 return rows;
}
function pl(id){const p=PLATFORMS.find(x=>x.id===id),s=el('span','hxv-pl');s.append(logo(p.logo),el('span','',p.name));return s;}
function drawHosts(){
 const box=$('hxv-table');if(!box)return;
 const rows=hostRows(),counts={};for(const r of rows)counts[r.platform]=(counts[r.platform]||0)+1;
 const px=window.hxPveHosts;
 // Platform strip: how many hosts each platform has, and where its own page is.
 const strip=$('hxv-platforms');
 strip.replaceChildren(...PLATFORMS.map(p=>{
  const connected=p.id==='proxmox'?px?.pve===true:p.id==='vmware'?(integ?.appliances?.systems||[]).some(x=>x.kind==='vmware'):(integ?.hyperv?.hosts||[]).length>0;
  const a=el('a','hxv-plat');a.href=p.id==='proxmox'?'#int-proxmox':p.id==='vmware'?'#int-vmware':'#int-hyperv';a.title='Open '+p.name;
  const t=el('span','hxv-plat-text');t.append(el('strong','',p.name),el('small','',counts[p.id]?`${counts[p.id]} host${counts[p.id]===1?'':'s'}`:connected?'Connected, no hosts yet':'Not connected'));
  a.append(logo(p.logo),t);a.dataset.on=String(!!counts[p.id]);return a;}));
 const list=table(['Host','Platform','Status','Load or VMs','Source','Last report'],rows,
  'No virtualization host yet. Choose Add host to connect Proxmox VE or vCenter, or to set up a Hyper-V host.');
 box.replaceChildren(list);
 if(integErr){const n=el('p','muted hxv-note',integErr);box.append(n);}
 $('hxv-time').textContent=rows.length?`${rows.length} host${rows.length===1?'':'s'}`:'';
}
window.hxHostsRefresh=()=>{if(onPage('hosts'))drawHosts();};

// ---- Add host wizard: 1 platform, 2 before you start, 3 connect ----
const STEPS=['Platform','Before you start','Connect'];
function wizardDraw(){
 const box=$('hxv-wizard');if(!box)return;box.hidden=!wizard.open;if(!wizard.open){box.replaceChildren();return;}
 const bar=el('div','hx-stepbar');bar.setAttribute('aria-label','Add host progress');
 STEPS.forEach((s,i)=>{const sp=el('span',i+1<wizard.step?'hx-done':'');if(i+1===wizard.step)sp.setAttribute('aria-current','step');sp.append(el('b','',i+1),document.createTextNode(' '+s));bar.append(sp);});
 const head=el('div','hxv-whead');head.append(el('h2','','Add a virtualization host'));
 const close=el('button','button secondary hxv-close','Close');close.type='button';close.addEventListener('click',()=>{wizard.open=false;wizardDraw();});head.append(close);
 const body=el('div','hxv-wbody'),p=PLATFORMS.find(x=>x.id===wizard.platform);
 if(wizard.step===1){
  body.append(el('p','','Which platform runs the host? HyperX RMM supports these three.'));
  const grid=el('div','hx-os-grid hxv-os-grid');
  for(const x of PLATFORMS){const b=el('button','hx-os');b.type='button';b.dataset.os=x.id;b.setAttribute('aria-pressed',String(wizard.platform===x.id));
   const ic=logo(x.logo);ic.classList.add('hx-os-icon');const t=el('span');t.append(el('strong','',x.name),el('small','',x.what));b.append(ic,t,el('span','hx-os-indicator'));
   b.addEventListener('click',()=>{wizard.platform=x.id;wizardDraw();});b.addEventListener('dblclick',()=>{wizard.platform=x.id;wizard.step=2;wizardDraw();});grid.append(b);}
  body.append(grid);
 }else if(wizard.step===2){
  const t=el('div','hxv-wtitle');t.append(logo(p.logo),el('h3','',p.name));body.append(t,el('p','',p.how),el('p','hxv-sub','You need:'));
  const ul=el('ul','hxv-needs');for(const n of p.needs)ul.append(el('li','',n));body.append(ul);
 }else{
  const t=el('div','hxv-wtitle');t.append(logo(p.logo),el('h3','',p.name));body.append(t);
  if(p.id==='proxmox'){const on=window.hxPveHosts?.pve===true;
   body.append(el('p','',on?'Proxmox VE is already connected, so every node of that cluster is listed here already. A node you add to the cluster in Proxmox appears within a minute. To change the token or add Proxmox Backup Server, run the wizard again.':'The Proxmox VE wizard gives you the four commands for the API token, tests the connection and shows which features the token\'s rights allow.'));}
  else if(p.id==='vmware')body.append(el('p','','The vCenter wizard asks for a name, the vCenter address and the read-only account, checks the certificate with you and tests the sign-in before it saves anything. Every ESXi host of that vCenter is then listed here.'));
  else body.append(el('p','','Open Add a device, choose Windows and run the install command on the Hyper-V host as an administrator. When the agent reports, the host and its VMs are listed here within 15 minutes. A Hyper-V host that already runs the agent is listed already.'));
  const go=el('a','button hxv-go',p.action);go.href=p.page;
  go.addEventListener('click',()=>{if(p.frame){const f=document.querySelector('#int-vmware iframe');if(f)f.setAttribute('src',p.frame);}wizard.open=false;wizardDraw();});
  body.append(go);
 }
 const foot=el('div','hx-wizard-footer');
 const back=el('button','button secondary','Back');back.type='button';back.hidden=wizard.step===1;back.addEventListener('click',()=>{wizard.step--;wizardDraw();});
 const next=el('button','button','Next');next.type='button';next.hidden=wizard.step===3;next.disabled=!wizard.platform;next.addEventListener('click',()=>{wizard.step++;wizardDraw();});
 foot.append(back.hidden?el('span'):back,next.hidden?el('span'):next);
 box.replaceChildren(head,bar,body,foot);
}
$('hxv-add')?.addEventListener('click',()=>{wizard={open:true,step:1,platform:wizard.platform};wizardDraw();$('hxv-wizard').scrollIntoView({block:'start',behavior:'smooth'});});

// ================================================================ Backups › Device backups
let fb=null,fbAt=0;
const STATE={success:['healthy','Succeeded'],warning:['warning','Finished with warnings'],failed:['critical','Failed'],interrupted:['critical','Interrupted'],missed:['warning','Missed'],cancelled:['warning','Cancelled']};
async function loadBackups(force){
 if(!force&&Date.now()-fbAt<30000)return;fbAt=Date.now();const st=$('dbk-status');
 try{fb=await getJSON('/updates/command/file-backup/api/state',{'X-HX-FileBackup':'1'});st.hidden=true;}
 catch(e){st.hidden=false;st.dataset.state='warn';st.textContent=e.status===403?'Your role cannot see device backups.':'Device backups could not be read: '+e.message;return;}
 drawBackups();
}
function planRows(plans,targets){
 const tname=id=>targets.find(t=>t.id===id)?.name||id||'—';
 return plans.map(p=>{
  const [lv,label]=!p.enabled?['unknown','Plan turned off']:p.last_state?STATE[p.last_state]||['unknown',p.last_state]:['unknown','Not run yet'];
  const dev=link(location.pathname+'?tab=backup#device/'+encodeURIComponent(p.host)+'/agents',p.host,'Open the Backup tab of '+p.host);
  const last=el('span','',p.last_finished?when(p.last_finished):'—');if(p.last_message)last.title=p.last_message;
  return {level:lv,cells:[dev,p.platform==='windows'?'Windows':p.platform==='linux'?'Linux':p.platform==='macos'?'macOS':p.platform||'—',status(lv,label),last,p.last_success?ago(p.last_success):'Never',p.enabled&&p.next?when(p.next):'—',tname(p.target)]};
 });
}
function drawBackups(){
 if(!fb||!$('dbk-files'))return;
 const targets=fb.targets||[],plans=fb.plans||[],images=fb.image_plans||[],all=[...plans,...images],day=Date.now()/1000-36*3600;
 const bad=all.filter(p=>p.enabled&&['failed','interrupted','missed'].includes(p.last_state)).length,stale=all.filter(p=>p.enabled&&!(p.last_success>day)).length;
 const k=(label,value,detail,level)=>window.kpi?window.kpi(label,value,detail,level):el('div','',`${label}: ${value}`);
 $('dbk-kpis').replaceChildren(k('File backup plans',String(plans.length),`${plans.filter(p=>p.enabled).length} turned on`,plans.length?'healthy':'unknown'),
  k('Image backup plans',String(images.length),`${images.filter(p=>p.enabled).length} turned on`,images.length?'healthy':'unknown'),
  k('Last run failed',String(bad),'Failed, interrupted or missed',all.length?(bad?'critical':'healthy'):'unknown'),
  k('No good backup in 36 h',String(stale),'Plans that are turned on',all.length?(stale?'warning':'healthy'):'unknown'));
 const head=['Device','Platform','Last run','Finished','Last good backup','Next','Stored on'];
 $('dbk-files').replaceChildren(table(head,planRows(plans,targets),'No device has a file backup plan. Open a device, choose its Backup tab and set a plan.'));
 $('dbk-images').replaceChildren(table(head,planRows(images,targets),'No device has an image backup plan. Open a Windows or Linux device, choose its Backup tab and set an image plan.'));
 $('dbk-targets').replaceChildren(table(['Name','Kind','Where','For'],targets.map(t=>({cells:[t.name||t.id,t.label||t.kind,t.where||'—',(t.platforms||[]).map(x=>x==='windows'?'Windows':x==='linux'?'Linux':x).join(', ')||'—']})),
  'No storage target yet. Add an S3 bucket or a Proxmox Backup Server on any device\'s Backup tab.'));
 $('dbk-time').textContent=fb.scheduler?.tick?'Scheduler checked '+ago(fb.scheduler.tick):'';
}

// ================================================================ routing
function route(){if(onPage('hosts')){drawHosts();loadIntegrations(false);}if(onPage('device-backups'))loadBackups(false);}
window.addEventListener('hashchange',route);
setInterval(()=>{if(document.hidden)return;if(onPage('hosts'))loadIntegrations(false);if(onPage('device-backups'))loadBackups(false);},15000);
route();
})();
