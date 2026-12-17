// HyperX RMM Proxmox wizard 2.1.0: Integrations › Proxmox VE & Backup Server. Connects Proxmox VE (one API token) and,
// optionally, Proxmox Backup Server (one API token). Each token gets ONE role that covers every Proxmox feature in
// HyperX RMM, so the wizard asks once per product. Optional: HyperX RMM works without it, and it can be run again.
// Administration › Proxmox status (#proxmox-setup) shows the same record read-only, with a link to the integration.
(()=>{'use strict';
const pages={status:document.getElementById('proxmox-setup'),manage:document.getElementById('int-proxmox')};if(!pages.status||!pages.manage)return;
let mode='manage',root=pages.manage;
const MANAGE='#int-proxmox';
function logo(){return window.hxLogo?window.hxLogo('proxmox'):null;}
const $=id=>document.getElementById(id);
function el(tag,attrs,...kids){const e=document.createElement(tag);for(const[k,v]of Object.entries(attrs||{})){if(v==null||v===false)continue;if(k==='class')e.className=v;else if(k==='text')e.textContent=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else e.setAttribute(k,v===true?'':v);}for(const k of kids)if(k!=null&&k!==false)e.append(k);return e;}
async function api(path){const r=await fetch('/api/proxmox/'+path,{credentials:'same-origin',cache:'no-store'});let d={};try{d=await r.json();}catch{}if(r.status===401){location.replace('/auth/');throw Error('Signed out');}if(!r.ok)throw Error(d.error||('Request failed ('+r.status+')'));return d;}
async function post(body){const r=await fetch('/api/proxmox',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-HX-Proxmox':'1'},body:JSON.stringify(body)});let d={};try{d=await r.json();}catch{}if(!r.ok)throw Error(d.error||(r.status===403?'Refused (403): use HyperX RMM from an administrator workstation':r.status===503?'The Proxmox connector is not running (hxproxmox.service)':'Request failed ('+r.status+')'));return d;}
function when(t){return typeof t==='number'?new Date(t*1000).toLocaleString([], {dateStyle:'medium',timeStyle:'short'}):'—';}
function p(text,cls){return el('p',{class:'pxw-p'+(cls?' '+cls:''),text});}
function btn(text,fn,cls){return el('button',{type:'button',class:'button '+(cls||''),text,onclick:fn});}
function twoClick(text,armed,fn){let timer=null;const b=btn(text,async()=>{if(!b.dataset.armed){b.dataset.armed='1';b.textContent=armed;timer=setTimeout(()=>{delete b.dataset.armed;b.textContent=text;},6000);return;}clearTimeout(timer);b.disabled=true;try{await fn();}catch(e){b.disabled=false;b.textContent=e.message;}},'secondary pxw-danger');return b;}
function li(...k){return el('li',{},...k);}
function code(t){return el('code',{text:t});}

// The one Proxmox VE role. Keep in step with features() in src/proxmox/hxproxmox.py (a test checks it).
const PVE_PRIVS={9:['Sys.Audit','VM.Audit','VM.Snapshot','VM.Backup','Datastore.Audit','Datastore.AllocateSpace','VM.GuestAgent.Audit','VM.GuestAgent.Unrestricted','VM.Migrate','SDN.Audit'],
                 8:['Sys.Audit','VM.Audit','VM.Snapshot','VM.Backup','Datastore.Audit','Datastore.AllocateSpace','VM.Monitor','VM.Migrate','SDN.Audit']};
const WHY=[['Sys.Audit','Read cluster, node, HA, replication and storage status, host graphs and task history'],['VM.Audit','See VMs and containers, their status and snapshots'],['VM.Snapshot','Take and delete snapshots (by hand, before patching, automatic clean-up)'],['VM.Backup','Start Backup now (vzdump in snapshot mode: the VM keeps running)'],['Datastore.Audit','List backups on the backup storage (recent backups, compliance)'],['Datastore.AllocateSpace','Write Backup now backups to the backup storage'],['VM.GuestAgent.Audit + VM.GuestAgent.Unrestricted (VE 9) or VM.Monitor (VE 8)','Install Agent: run the installer inside a VM through the QEMU guest agent'],['VM.Migrate','Rolling node maintenance: move VMs to another node before a node restarts'],['SDN.Audit','Networks & VLANs: read SDN zones and VNets']];
const PVE_TOKEN='hyperx-rmm@pve!rmm',PBS_TOKEN='hyperx-rmm@pbs!rmm';
function pveCreate(major,t){const [user,name]=(t||PVE_TOKEN).split('!');return [`pveum role add HyperXRMM -privs "${PVE_PRIVS[major].join(',')}"`,`pveum user add ${user} --comment "HyperX RMM"`,`pveum acl modify / -user ${user} -role HyperXRMM`,`pveum user token add ${user} ${name} --privsep 0 --comment "HyperX RMM"`].join('\n');}
function pveUpdate(major,t){const tok=t||PVE_TOKEN,user=tok.split('!')[0];return [`pveum role modify HyperXRMM -privs "${PVE_PRIVS[major].join(',')}"`,`pveum acl modify / -user ${user} -role HyperXRMM`,`pveum acl modify / -token '${tok}' -role HyperXRMM`].join('\n');}
function pbsCreate(t){const [user,name]=(t||PBS_TOKEN).split('!');return [`proxmox-backup-manager user create ${user} --comment "HyperX RMM"`,`proxmox-backup-manager acl update / Audit --auth-id ${user}`,`proxmox-backup-manager user generate-token ${user} ${name}`,`proxmox-backup-manager acl update / Audit --auth-id '${t||PBS_TOKEN}'`].join('\n');}

function cmdBox(text,label){const pre=el('pre',{class:'pxw-cmd',text});const b=btn('Copy',async()=>{try{await navigator.clipboard.writeText(text);b.textContent='Copied';setTimeout(()=>b.textContent='Copy',1500);}catch{const r=document.createRange();r.selectNodeContents(pre);const s=getSelection();s.removeAllRanges();s.addRange(r);b.textContent='Selected: press Ctrl+C';}},'secondary pxw-copy');return el('div',{class:'pxw-cmdbox'},el('div',{class:'pxw-cmdhead'},el('strong',{text:label||'Shell'}),b),pre);}
function tabs(pairs){const bar=el('div',{class:'pxw-tabs',role:'tablist'}),panes=[];pairs.forEach(([name,content],i)=>{const pane=el('div',{class:'pxw-pane',role:'tabpanel',hidden:i>0||null},...content);const t=el('button',{type:'button',role:'tab',class:'pxw-tab','aria-selected':String(i===0),text:name,onclick:()=>{for(const x of bar.children)x.setAttribute('aria-selected',String(x===t));panes.forEach(pp=>pp.hidden=pp!==pane);}});bar.append(t);panes.push(pane);});return el('div',{class:'pxw-tabwrap'},bar,...panes);}
function fpBlock(list,where){return el('div',{class:'pxw-fp'},p(`These addresses use a certificate that is not publicly trusted (Proxmox makes its own on install). Compare each fingerprint with ${where}. Continue only if they match exactly; HyperX RMM then trusts only that certificate.`,'pxw-warn'),...list.map(c=>el('div',{class:'pxw-fprow'},el('strong',{text:c.endpoint}),el('code',{text:c.fingerprint}))));}
function featureTable(features){return el('table',{class:'pxw-table'},el('thead',{},el('tr',{},el('th',{text:'Feature'}),el('th',{text:'Token rights'}))),el('tbody',{},...features.map(f=>el('tr',{},el('td',{text:f.label}),el('td',{},el('span',{class:'pxw-pill '+(f.ok?'pxw-good':'pxw-bad'),text:f.ok?'Ready':'Missing '+f.missing.join(', ')}))))));}

let status=null,step=1,pveSaved=false,pbsSaved=false,pveTest=null,pveForm={},pbsTest=null,pbsForm={},major=9;
const STEPS=['Before you start','Proxmox VE token','Connect Proxmox VE','Proxmox Backup Server','Finish'];
function stepbar(){return el('div',{class:'hx-stepbar pxw-stepbar','aria-label':'Proxmox wizard progress'},...STEPS.map((s,i)=>el('span',{class:i+1<step?'hx-done':null,'aria-current':i+1===step?'step':null},el('b',{text:String(i+1)}),' '+s)));}
function footer(back,next,nextText,nextDisabled){const n=next?btn(nextText||'Next',next):null;if(n&&nextDisabled)n.disabled=true;return el('div',{class:'hx-wizard-footer'},back?btn('Back',back,'secondary'):el('span'),n||el('span'));}
function go(n){step=n;render();root.querySelector('.hx-wizard')?.scrollIntoView({block:'start',behavior:'smooth'});}

// ------------------------------------------------------------------ the record: what is connected now
function summary(){const s=status||{},pb=s.pbs||{};const cards=el('div',{class:'grid two pxw-cards'});
 const manage=mode==='manage'&&!window.hxReadOnly?.();
 const pveCard=el('article',{class:'panel pxw-card'},el('div',{class:'pxw-cardhead'},el('h2',{class:'pxw-brand'},logo(),'Proxmox VE'),el('span',{class:'pxw-pill '+(s.configured?'pxw-good':'pxw-muted'),text:s.configured?'Connected':'Not connected'})));
 if(s.configured){pveCard.append(el('dl',{class:'pxw-facts'},el('div',{},el('dt',{text:'Version'}),el('dd',{text:s.pve_version||'—'})),el('div',{},el('dt',{text:s.cluster?'Cluster':'Setup'}),el('dd',{text:s.cluster||'Single node'})),el('div',{},el('dt',{text:'API token'}),el('dd',{text:s.token_id})),el('div',{},el('dt',{text:'Addresses HyperX RMM uses'}),el('dd',{text:(s.endpoints||[]).join(', ')})),el('div',{},el('dt',{text:'Connected'}),el('dd',{text:when(s.configured_at)+(s.configured_by?' by '+s.configured_by:'')}))),
   (s.nodes||[]).length?el('table',{class:'pxw-table'},el('thead',{},el('tr',{},el('th',{text:'Node'}),el('th',{text:'Address'}),el('th',{text:'State at connect'}))),el('tbody',{},...s.nodes.map(n=>el('tr',{},el('td',{text:n.name}),el('td',{text:n.ip||'—'}),el('td',{text:n.online?'Online':'Offline'}))))):null);
  const feat=el('div',{class:'pxw-featbox'},p('Checking what the token can do…'));pveCard.append(feat);
  api('features').then(r=>{feat.replaceChildren(featureTable(r.features));if(r.features.some(f=>!f.ok))feat.append(p('One command adds the missing rights to the HyperX RMM role (Proxmox node › Shell). Nothing else changes:','pxw-warn'),cmdBox(r.commands.update,'Proxmox VE node shell'));}).catch(e=>feat.replaceChildren(p(e.message,'pxw-bad')));
  if(manage)pveCard.append(el('div',{class:'pxw-actions'},btn('Change token or addresses',()=>{pveTest=null;go(2);},'secondary'),twoClick('Disconnect','Click again: VM cards, snapshots, backups and cluster data stop',async()=>{await post({action:'forget'});await load();})));}
 else pveCard.append(p('Snapshots before patching, Backup now, recent backups, open-snapshot badges, Install Agent on VMs, cluster, HA, replication and host graphs.'),el('div',{class:'pxw-actions'},manage?btn('Connect Proxmox VE',()=>go(1)):el('a',{class:'button',href:MANAGE,text:'Connect Proxmox VE'})));
 const pbsCard=el('article',{class:'panel pxw-card'},el('div',{class:'pxw-cardhead'},el('h2',{class:'pxw-brand'},logo(),'Proxmox Backup Server'),el('span',{class:'pxw-pill '+(pb.configured?'pxw-good':'pxw-muted'),text:pb.configured?'Connected':'Not connected'})));
 if(pb.configured){pbsCard.append(el('dl',{class:'pxw-facts'},el('div',{},el('dt',{text:'Address'}),el('dd',{text:pb.endpoint})),el('div',{},el('dt',{text:'Version'}),el('dd',{text:pb.version||'—'})),el('div',{},el('dt',{text:'API token'}),el('dd',{text:pb.token_id})),el('div',{},el('dt',{text:'Datastores'}),el('dd',{text:(pb.datastores||[]).join(', ')||'—'})),el('div',{},el('dt',{text:'Backup now goes to'}),el('dd',{text:s.backup_storage||'automatic'})),el('div',{},el('dt',{text:'Connected'}),el('dd',{text:when(pb.configured_at)+(pb.configured_by?' by '+pb.configured_by:'')}))),
   manage?el('div',{class:'pxw-actions'},btn('Change',()=>{pbsTest=null;go(4);},'secondary'),twoClick('Disconnect','Click again: backup compliance and datastore usage stop',async()=>{await post({action:'pbs_forget'});await load();})):'');}
 else pbsCard.append(p('Backup compliance (newest backup of every VM, verification, failed jobs) and datastore usage. Read-only.'),el('div',{class:'pxw-actions'},manage?btn(s.configured?'Connect Proxmox Backup Server':'Connect Proxmox VE first',()=>go(4),s.configured?'':'secondary'):el('a',{class:'button'+(s.configured?'':' secondary'),href:MANAGE,text:s.configured?'Connect Proxmox Backup Server':'Connect Proxmox VE first'})));
 if(!s.configured&&manage)pbsCard.querySelector('.pxw-actions button').disabled=true;
 cards.append(pveCard,pbsCard);return cards;}

// ------------------------------------------------------------------ wizard steps
function step1(){return [el('h2',{text:'Connect Proxmox to HyperX RMM'}),
 p('This wizard connects HyperX RMM to Proxmox VE and, if you have one, Proxmox Backup Server. It takes about 5 minutes. You create one API token in each product, give it one role, and paste it here once. Every Proxmox feature in HyperX RMM uses that one token: there are no extra tokens per feature.'),
 el('h3',{text:'You need'}),el('ul',{class:'pxw-list'},
  li(el('b',{text:'Proxmox VE 8 or 9'}),', a single node or a cluster. Any node of a cluster works: HyperX RMM reads the whole cluster through it. You can give several node addresses so it keeps working when one node is down.'),
  li(el('b',{text:'Network: '}),'the HyperX RMM server must reach each node on TCP ',code('8006'),' (HTTPS) and the backup server on TCP ',code('8007'),'. Allow that in any firewall between them (Proxmox: Datacenter › Firewall).'),
  li(el('b',{text:'Administrator access to Proxmox: '}),'the root account (or another administrator) in the web interface, to open a node ',el('i',{text:'Shell'}),' or the Permissions pages.'),
  li(el('b',{text:'For Install Agent (optional): '}),'the QEMU guest agent installed and turned on in the VMs (VM › Options › QEMU Guest Agent).')),
 el('h3',{text:'What the HyperX RMM role allows, and why'}),
 el('table',{class:'pxw-table'},el('thead',{},el('tr',{},el('th',{text:'Proxmox VE privilege'}),el('th',{text:'Used for'}))),el('tbody',{},...WHY.map(([a,b])=>el('tr',{},el('td',{},code(a)),el('td',{text:b}))))),
 p('The role cannot create, change, start, stop or delete VMs, change storage, users or permissions, open consoles, or restore backups. The token secret is stored on the HyperX RMM server only (root-only folder, used by the Proxmox connector service) and is never shown again.','pxw-note'),
 p('Proxmox Backup Server gets a read-only token with the built-in Audit role (step 4, optional).','pxw-note'),
 footer(null,()=>go(2),'Start')];}

function step2(){const ver=el('select',{class:'pxw-select','aria-label':'Proxmox VE version'},el('option',{value:'9',text:'Proxmox VE 9',selected:major===9||null}),el('option',{value:'8',text:'Proxmox VE 8',selected:major===8||null}));
 const cli=el('div');const gui=el('div');
 function fill(){major=Number(ver.value);cli.replaceChildren(
   el('ol',{class:'pxw-steps'},li('Open the Proxmox VE web interface (',code('https://NODE:8006'),') and sign in as ',code('root'),'.'),li('In the tree on the left, click a node (for example ',code('pve1'),'), then ',el('b',{text:'Shell'}),' (a terminal opens in the page).'),li('Paste the four lines below and press Enter. They create the role, a user for HyperX RMM, give the user the role on the whole datacenter (',code('/'),'), and create the API token.'),
    li('The last command prints a table. Copy the value in the ',el('b',{text:'value'}),' row (it looks like ',code('xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx'),'). Proxmox shows it only once. The token ID is the ',el('b',{text:'full-tokenid'}),' row: ',code(PVE_TOKEN),'.')),
   cmdBox(pveCreate(major),'Proxmox VE node shell (Proxmox VE '+major+')'),
   el('details',{class:'pxw-details'},el('summary',{text:'The role or user already exists (you ran this before, or HyperX Ops was connected)'}),p('Proxmox refuses to create them twice. These lines bring the existing role up to date and give it to the user and the token. Then create a new token with the last line above, or keep using the old token.'),cmdBox(pveUpdate(major),'Update an existing role')),
   el('details',{class:'pxw-details'},el('summary',{text:'Use a different user or token name'}),p('Replace hyperx-rmm@pve and rmm in the lines above. Keep --privsep 0: the token then has exactly the user’s rights. With privilege separation on, also run the last line of "Update an existing role" for the token.')));
  gui.replaceChildren(el('ol',{class:'pxw-steps'},
   li(el('b',{text:'Create the role. '}),'Datacenter › Permissions › ',el('b',{text:'Roles'}),' › ',el('b',{text:'Create'}),'. Name: ',code('HyperXRMM'),'. Privileges: tick each of these, then ',el('b',{text:'Create'}),':',el('div',{class:'pxw-privs'},...PVE_PRIVS[major].map(x=>code(x)))),
   li(el('b',{text:'Create the user. '}),'Datacenter › Permissions › ',el('b',{text:'Users'}),' › ',el('b',{text:'Add'}),'. User name: ',code('hyperx-rmm'),'. Realm: ',el('b',{text:'Proxmox VE authentication server'}),'. No password is needed (leave it empty). Comment: HyperX RMM. ',el('b',{text:'Add'}),'.'),
   li(el('b',{text:'Give the user the role. '}),'Datacenter › ',el('b',{text:'Permissions'}),' › ',el('b',{text:'Add'}),' › ',el('b',{text:'User Permission'}),'. Path: ',code('/'),'. User: ',code('hyperx-rmm@pve'),'. Role: ',code('HyperXRMM'),'. ',el('b',{text:'Propagate'}),': ticked. ',el('b',{text:'Add'}),'.'),
   li(el('b',{text:'Create the token. '}),'Datacenter › Permissions › ',el('b',{text:'API Tokens'}),' › ',el('b',{text:'Add'}),'. User: ',code('hyperx-rmm@pve'),'. Token ID: ',code('rmm'),'. ',el('b',{text:'Privilege Separation'}),': ',el('b',{text:'untick'}),' it. Expire: never. ',el('b',{text:'Add'}),'.'),
   li(el('b',{text:'Copy the secret. '}),'Proxmox shows the Token ID (',code(PVE_TOKEN),') and the ',el('b',{text:'Secret'}),' once. Copy both; you paste them in the next step.')),
   p('The role already exists? Datacenter › Permissions › Roles › HyperXRMM › Edit, tick any privilege from the list that is not ticked yet, OK.','pxw-note'));}
 ver.addEventListener('change',fill);fill();
 return [el('h2',{text:'Create the Proxmox VE token'}),p('Use the command line (fastest: one paste) or the web interface. Both make the same role, user and token.'),
  el('label',{class:'pxw-inline'},'Your Proxmox VE version ',ver,el('small',{text:' (node › Summary shows it; VE 8 uses VM.Monitor instead of the two guest agent privileges)'})),
  tabs([['Command line (CLI)',[cli]],['Web interface (GUI)',[gui]]]),footer(()=>go(1),()=>go(3),'I have the token ID and secret')];}

function step3(){const s=status||{};const eps=el('textarea',{id:'pxw-eps',rows:'3',spellcheck:'false',placeholder:'pve1.example.com\npve2.example.com',text:(pveForm.endpoints||(s.endpoints||[]).join('\n'))});
 const tid=el('input',{id:'pxw-tid',autocomplete:'off',spellcheck:'false',value:pveForm.token_id||s.token_id||PVE_TOKEN});
 const sec=el('input',{id:'pxw-sec',type:'password',autocomplete:'new-password',spellcheck:'false',placeholder:s.configured?'Leave empty to keep the saved secret':'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx',value:pveForm.secret||''});
 const out=el('div',{class:'pxw-result',role:'status'});let confirm=null;
 const testBtn=btn('Test connection',()=>run(false));const saveBtn=btn('Save',()=>run(true));saveBtn.disabled=!pveTest;
 async function run(save){testBtn.disabled=saveBtn.disabled=true;out.replaceChildren(p(save?'Saving…':'Testing the token against Proxmox VE…','pxw-busy'));pveForm={endpoints:eps.value,token_id:tid.value.trim(),secret:sec.value.trim()};
  const trust={};for(const c of confirm||[])trust[c.endpoint]=c.fingerprint;
  try{const r=await post({action:'setup',token_id:pveForm.token_id,secret:pveForm.secret,endpoints:pveForm.endpoints,trust,save});
   if(r.confirm){confirm=r.confirm;out.replaceChildren(fpBlock(r.confirm,'Proxmox: node › System › Certificates › pve-ssl.pem › View Certificate (SHA-256)'),btn('They match: trust and test',()=>run(save)));testBtn.disabled=false;return;}
   pveTest=r;pveSaved=save;major=Number(String(r.version||'9').split('.')[0])||9;
   if(save){pveForm.secret='';await load(true);return;}
   out.replaceChildren(...pveView(r,false,eps));
  }catch(e){pveTest=null;out.replaceChildren(p(e.message,'pxw-bad'),hint(e.message));}
  finally{testBtn.disabled=false;saveBtn.disabled=!pveTest;}}
 const nextBtn=btn('Next: Proxmox Backup Server',()=>go(4));nextBtn.disabled=!(status&&status.configured);
 if(pveTest)out.replaceChildren(...pveView(pveTest,pveSaved,eps));
 return [el('h2',{text:'Connect Proxmox VE'}),
  p('Test checks the address, the certificate and every right of the token, without saving anything. Save stores the token and starts using it.'),
  el('div',{class:'pxw-form'},
   el('label',{},'Node addresses',eps,el('small',{text:'One per line: a DNS name or IP address of each node (port 8006 is added). HyperX RMM tries them in order. One node is enough for a whole cluster.'})),
   el('label',{},'API token ID',tid,el('small',{text:'The full-tokenid, user@realm!token.'})),
   el('label',{},'Secret',sec,el('small',{text:'The token value Proxmox showed once.'}))),
  el('div',{class:'pxw-actions'},testBtn,saveBtn),out,
  el('div',{class:'hx-wizard-footer'},btn('Back',()=>go(2),'secondary'),el('div',{class:'pxw-actions'},btn('Skip for now',()=>go(5),'secondary'),nextBtn))];}

function pveView(r,save,eps){
   const kids=[p(`${save?'Saved. ':''}Proxmox VE ${r.version} answered: ${r.cluster?'cluster '+r.cluster:'single node'}, ${r.nodes.length} node${r.nodes.length===1?'':'s'}, ${r.vms} VMs and containers.`,'pxw-good')];
   if(r.nodes.length)kids.push(el('table',{class:'pxw-table'},el('thead',{},el('tr',{},el('th',{text:'Node'}),el('th',{text:'Address'}),el('th',{text:'State'}))),el('tbody',{},...r.nodes.map(n=>el('tr',{},el('td',{text:n.name}),el('td',{text:n.ip||'—'}),el('td',{text:n.online?'Online':'Offline'}))))));
   const other=r.nodes.filter(n=>n.ip&&!(pveForm.endpoints||'').includes(n.ip)&&!(pveForm.endpoints||'').toLowerCase().includes(n.name.toLowerCase()));
   if(other.length&&!save)kids.push(p(`Tip: add the other node${other.length>1?'s':''} too, so HyperX RMM keeps working while one node restarts.`,'pxw-note'),btn('Add '+other.map(n=>n.ip).join(', '),()=>{eps.value=(eps.value.trim()+'\n'+other.map(n=>n.ip).join('\n')).trim();},'secondary'));
   kids.push(featureTable(r.features));
   if(r.features.some(f=>!f.ok))kids.push(p('Some features are missing rights. You can save now (the rest works), or run this on a node shell and test again:','pxw-warn'),cmdBox(r.commands.update,'Proxmox VE node shell'));
   if(r.offline)kids.push(p('Not reachable right now: '+r.offline.join('; '),'pxw-warn'));
   if(r.warning||(r.too_much||[]).length)kids.push(p(r.warning||('This token can do more than HyperX RMM needs: '+r.too_much.join(', ')),'pxw-warn'));
   return kids;}
function hint(msg){const m=String(msg);
 if(/401/.test(m))return p('Check the token ID (full-tokenid, with the !) and the secret. If you lost the secret, delete the token in Proxmox and create it again with the last command of step 2.','pxw-note');
 if(/Cannot reach|did not answer|No Proxmox node answered/.test(m))return p('From the HyperX RMM server, test with:  curl -k https://ADDRESS:8006  (or :8007 for the backup server). A timeout means a firewall or the wrong address.','pxw-note');
 if(/missing/.test(m))return p('Run the commands from step 2 (or "Update an existing role"), then Test again.','pxw-note');
 return null;}

function pbsView(r,save){
   const ours=(r.storages||[]).filter(x=>x.ours);
   const kids=[p(`${save?'Saved. ':''}Proxmox Backup Server ${r.version} answered. Datastores: ${(r.datastores||[]).join(', ')||'none'}.`,'pxw-good')];
   if((r.storages||[]).length)kids.push(el('table',{class:'pxw-table'},el('thead',{},el('tr',{},el('th',{text:'Proxmox VE storage'}),el('th',{text:'Server'}),el('th',{text:'Datastore'}),el('th',{text:'Checked'}))),el('tbody',{},...r.storages.map(x=>el('tr',{},el('td',{text:x.storage}),el('td',{text:x.server}),el('td',{text:x.datastore+(x.namespace?' / '+x.namespace:'')}),el('td',{},el('span',{class:'pxw-pill '+(x.ours?'pxw-good':'pxw-muted'),text:x.ours?'This server':'Another server'})))))));
   if(!ours.length)kids.push(p('No Proxmox VE storage points at this backup server yet, so there are no VM backups to check. In Proxmox VE: Datacenter › Storage › Add › Proxmox Backup Server, with this server’s address and datastore. Then test again.','pxw-warn'));
   if(r.warning)kids.push(p(r.warning,'pxw-warn'));
   return kids;}
function step4(){const s=status||{},pb=s.pbs||{};
 const ep=el('input',{id:'pxw-pbs-ep',spellcheck:'false',placeholder:'pbs.example.com',value:pbsForm.endpoint||pb.endpoint||''});
 const tid=el('input',{id:'pxw-pbs-tid',autocomplete:'off',spellcheck:'false',value:pbsForm.token_id||pb.token_id||PBS_TOKEN});
 const sec=el('input',{id:'pxw-pbs-sec',type:'password',autocomplete:'new-password',spellcheck:'false',placeholder:pb.configured?'Leave empty to keep the saved secret':'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx',value:pbsForm.secret||''});
 const out=el('div',{class:'pxw-result',role:'status'});let confirm=null;
 const testBtn=btn('Test connection',()=>run(false));const saveBtn=btn('Save',()=>run(true));saveBtn.disabled=!pbsTest;
 async function run(save){testBtn.disabled=saveBtn.disabled=true;out.replaceChildren(p(save?'Saving…':'Testing the token against Proxmox Backup Server…','pxw-busy'));pbsForm={endpoint:ep.value.trim(),token_id:tid.value.trim(),secret:sec.value.trim()};
  const trust={};for(const c of confirm||[])trust[c.endpoint]=c.fingerprint;
  try{const r=await post({action:'pbs_setup',endpoint:pbsForm.endpoint,token_id:pbsForm.token_id,secret:pbsForm.secret,trust,save});
   if(r.confirm){confirm=r.confirm;out.replaceChildren(fpBlock(r.confirm,'Proxmox Backup Server: Dashboard › Show Fingerprint'),btn('It matches: trust and test',()=>run(save)));testBtn.disabled=false;return;}
   pbsTest=r;pbsSaved=save;
   if(save){pbsForm.secret='';await load(true);return;}
   out.replaceChildren(...pbsView(r,false));
  }catch(e){pbsTest=null;out.replaceChildren(p(e.message,'pxw-bad'),hint(e.message));}
  finally{testBtn.disabled=false;saveBtn.disabled=!pbsTest;}}
 if(pbsTest)out.replaceChildren(...pbsView(pbsTest,pbsSaved));
 const cli=[el('ol',{class:'pxw-steps'},li('Open the Proxmox Backup Server web interface (',code('https://PBS:8007'),') and sign in as ',code('root@pam'),'.'),li('Click ',el('b',{text:'Administration'}),' › ',el('b',{text:'Shell'}),'.'),li('Paste the four lines below and press Enter. They create a user, give the user and its token the read-only ',code('Audit'),' role on ',code('/'),', and create the token.'),li('The third command prints the token: copy the ',el('b',{text:'value'}),' (the secret). The token ID is ',code(PBS_TOKEN),'.')),cmdBox(pbsCreate(),'Proxmox Backup Server shell')];
 const gui=[el('ol',{class:'pxw-steps'},
  li(el('b',{text:'Create the user. '}),'Configuration › Access Control › ',el('b',{text:'User Management'}),' › ',el('b',{text:'Add'}),'. User name: ',code('hyperx-rmm'),'. Realm: ',code('pbs'),'. Any long password (it is not used). ',el('b',{text:'Add'}),'.'),
  li(el('b',{text:'Create the token. '}),'Configuration › Access Control › ',el('b',{text:'API Token'}),' › ',el('b',{text:'Add'}),'. User: ',code('hyperx-rmm@pbs'),'. Token name: ',code('rmm'),'. ',el('b',{text:'Add'}),'. Copy the ',el('b',{text:'Secret'}),' now; it is shown once.'),
  li(el('b',{text:'Give the user the Audit role. '}),'Configuration › Access Control › ',el('b',{text:'Permissions'}),' › ',el('b',{text:'Add'}),' › ',el('b',{text:'User Permission'}),'. Path: ',code('/'),'. User: ',code('hyperx-rmm@pbs'),'. Role: ',code('Audit'),'. Propagate: ticked. ',el('b',{text:'Add'}),'.'),
  li(el('b',{text:'Give the token the Audit role. '}),'Permissions › ',el('b',{text:'Add'}),' › ',el('b',{text:'API Token Permission'}),'. Path: ',code('/'),'. API Token: ',code(PBS_TOKEN),'. Role: ',code('Audit'),'. Propagate: ticked. ',el('b',{text:'Add'}),'.')),
  p('A backup server token always needs its own permission, even when its user has one: the token can never do more than both together.','pxw-note')];
 return [el('h2',{text:'Proxmox Backup Server (optional)'}),
  p('Backup compliance needs read access to your backup server: the newest backup of every VM and container, whether it was verified, and datastore usage. The token is read-only (Audit role): it cannot delete, prune or restore. Backup now does not need this token; Proxmox VE writes those backups with its own storage connection.'),
  p('Optional: Verify Backup Now on the device page verifies a VM’s newest backup when the backup server never verified it. That needs Datastore.Verify, which the built-in DatastoreReader role on the datastore adds (it can also read backups). Skip it to keep the token read-only; the device card shows the exact command when you want it.','pxw-note'),
  tabs([['Command line (CLI)',cli],['Web interface (GUI)',gui]]),
  el('div',{class:'pxw-form'},el('label',{},'Backup server address',ep,el('small',{text:'DNS name or IP address (port 8007 is added). Use the same server as your Proxmox VE backup storage.'})),el('label',{},'API token ID',tid),el('label',{},'Secret',sec)),
  el('div',{class:'pxw-actions'},testBtn,saveBtn),out,
  el('div',{class:'hx-wizard-footer'},btn('Back',()=>go(3),'secondary'),el('div',{class:'pxw-actions'},btn('Skip',()=>go(5),'secondary'),btn('Next',()=>go(5))))];}

function step5(){const s=status||{};return [el('h2',{text:s.configured?'Proxmox is connected':'Nothing connected yet'}),
 s.configured?el('ul',{class:'pxw-list'},
  li(el('b',{text:'All devices: '}),'VM badges and open snapshots on every agent that is a Proxmox VM (refreshed every 12 seconds while the list is open), and a list of Proxmox VMs without the agent with ',el('b',{text:'Install Agent'}),'.'),
  li(el('b',{text:'Device page: '}),'a Proxmox VM card with Take snapshot, Backup now, Delete all snapshots and the newest backups.'),
  li(el('b',{text:'Patching: '}),'a snapshot before patches install, deleted an hour after a successful update (change it in the card’s Settings).'),
  li(el('b',{text:'Virtualization: '}),'hosts with 15-minute graphs, cluster, HA and replication.'),
  li(el('b',{text:'Compliance: '}),(s.pbs||{}).configured?'backup compliance for every VM and container (first results within 5 minutes).':'backup compliance appears once Proxmox Backup Server is connected.')):p('You can run this wizard again at any time from Integrations › Proxmox VE & Backup Server.'),
 el('div',{class:'pxw-actions'},el('a',{class:'button',href:'#agents',text:'All devices'}),el('a',{class:'button secondary',href:'#hosts',text:'Virtualization hosts'}),el('a',{class:'button secondary',href:'#compliance',text:'Compliance'})),
 el('div',{class:'hx-wizard-footer'},btn('Back',()=>go(4),'secondary'),btn('Close the wizard',()=>{step=0;render();},'secondary'))];}

function render(){const manage=mode==='manage'&&!window.hxReadOnly?.();
 const head=el('div',{class:'pagehead hx-int-head'},el('span',{class:'hx-int-logo'},logo()),el('div',{},el('div',{class:'eyebrow',text:manage?'HYPERX RMM / INTEGRATIONS':'HYPERX RMM / ADMINISTRATION'}),el('h1',{text:manage?'Proxmox VE & Backup Server':'Proxmox status'}),
  el('p',{text:manage?'Optional. Proxmox VE and Proxmox Backup Server: one API token for each, asked once, covering every Proxmox feature.':'What HyperX RMM is connected to in Proxmox, and what its tokens can do. Connect, change or disconnect on the integration page.'}),
  manage?null:el('a',{class:'button',href:MANAGE,text:'Open the Proxmox integration'})));
 const kids=[head];if(!status){kids.push(p('Loading…'));root.replaceChildren(...kids);return;}
 if(status.unavailable)kids.push(p('The Proxmox connector is not running on the HyperX RMM server (hxproxmox.service). Run: systemctl restart hxproxmox.service','pxw-bad'));
 else if(!manage)kids.push(el('div',{class:'pxw-service'},el('span',{class:'pxw-pill pxw-good',text:'Running'}),' Proxmox connector (hxproxmox.service) · checked '+new Date().toLocaleTimeString([], {hour:'2-digit',minute:'2-digit',second:'2-digit'})));
 kids.push(summary());
 if(!manage){root.replaceChildren(...kids);return;}
 if(step>0){const body={1:step1,2:step2,3:step3,4:step4,5:step5}[step]();kids.push(el('div',{class:'hx-wizard panel pxw-wizard'},stepbar(),...body.filter(Boolean)));}
 else kids.push(el('div',{class:'pxw-actions'},btn('Run the wizard again',()=>go(1),'secondary')));
 root.replaceChildren(...kids);}

async function load(keepStep){try{status=await api('status');if(status.state==='not_configured'&&status.configured===false&&!status.version)status.unavailable=true;}catch(e){status={unavailable:true};}
 if(!keepStep)step=status.configured?0:1;render();}
function route(){const h=location.hash;if(h!=='#proxmox-setup'&&h!==MANAGE)return;mode=h===MANAGE?'manage':'status';root=pages[mode];pages[mode==='manage'?'status':'manage'].replaceChildren();load();}
window.addEventListener('hashchange',route);window.addEventListener('hx-role',route);route();
})();
