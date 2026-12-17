/* HyperX RMM Proxmox management 1.0: ZFS pools (create from unused disks, destroy an empty pool), VLAN networks as SDN
   VNets (create, delete an unused one), the management token those changes run with, and the cluster wizards (create,
   join a node, add a QDevice: pre-flight checks and the commands to paste). Every change asks to type the name, needs
   the "Proxmox changes" permission and may wait for a second person's approval. Every value is rendered as text (CSP:
   no inline script). Self-contained: it fills #pve-manage wherever that section lives. */
(()=>{'use strict';const $=id=>document.getElementById(id);if(!$('pve-manage'))return;
const n=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
const add=(p,...c)=>{p.append(...c.filter(x=>x!==null&&x!==undefined&&x!==false));return p;};
const ch=e=>{e.setAttribute('data-hx-change','');return e;};
const gb=v=>typeof v==='number'?(v>=1e12?(v/1e12).toFixed(1)+' TB':Math.round(v/1e9)+' GB'):'—';
let tab='zfs',M=null,C=null,H=null,NW=null,loaded=false;
async function get(path){const r=await fetch('/api/proxmox/'+path,{credentials:'same-origin',cache:'no-store'});let d={};try{d=await r.json();}catch{}if(r.status===401){location.replace('/auth/');throw Error('Signed out');}if(!r.ok)throw Error(d.error||('Request failed ('+r.status+')'));return d;}
async function post(body){const r=await fetch('/api/proxmox',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-HX-Proxmox':'1'},body:JSON.stringify(body)});
 let d={};try{d=await r.json();}catch{}if(!r.ok){const e=Error(d.error||(r.status===403?'Your role cannot make Proxmox changes':'Request failed ('+r.status+')'));e.approval=r.status===409;throw e;}return d;}
function say(out,text,cls){out.className='pm-out'+(cls?' '+cls:'');out.textContent=text;}
async function follow(job,out,done){say(out,'Running…');for(let i=0;i<720;i++){await new Promise(r=>setTimeout(r,2500));let j;try{j=await get('job?id='+encodeURIComponent(job.id));}catch(e){say(out,e.message,'pm-bad');return;}
 if(j.state==='done'){say(out,'Done.','pm-good');if(done)done();return;}if(j.state==='failed'){say(out,j.error||'Failed','pm-bad');return;}}say(out,'Still running: check Proxmox VE tasks.');}
async function change(body,out,done){say(out,'Sending…');try{const r=await post(body);if(r.error)throw Error(r.error);if(r.id&&r.state)await follow(r,out,done);else{say(out,'Done.','pm-good');if(done)done();}}
 catch(e){say(out,e.message,e.approval?'':'pm-bad');}}
function field(label,input){return add(n('label','',label),input);}
function input(type,attrs){const i=n('input');i.type=type;for(const[k,v]of Object.entries(attrs||{}))i.setAttribute(k,v);return i;}
function select(opts,val){const s=n('select');for(const[v,t]of opts){const o=n('option','',t);o.value=v;s.append(o);}if(val!==undefined)s.value=val;return s;}
function cmd(text,where){const b=n('button','button secondary','Copy');b.type='button';const pre=n('pre','',text);b.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(text);b.textContent='Copied';}catch{b.textContent='Select and copy';}setTimeout(()=>b.textContent='Copy',1500);});
 return add(n('div',''),where?n('p','muted',where):null,add(n('div','pm-cmd'),pre,b));}
function card(title,text,...kids){return add(n('article','panel pm-card'),n('h3','',title),text?n('p','',text):null,...kids);}
function tokenNotice(){if(M&&M.configured)return null;return add(n('p','notice'),'Changes run with a separate management token, which is not set up yet. Create it under the Management token tab.');}
// ------------------------------------------------------------------ ZFS
function zfsView(){const box=n('div','pm-grid');if(!C){box.append(n('p','empty','Loading disks…'));return box;}
 const nodes=Object.keys(C.nodes);const node=select(nodes.map(x=>[x,x]));const name=input('text',{placeholder:'tank',maxlength:31,pattern:'[a-z][a-z0-9_-]{1,30}'});
 const raid=select(Object.keys(C.raid).map(k=>[k,{single:'Single disk (no redundancy)',mirror:'Mirror',raid10:'RAID10 (striped mirrors)',raidz:'RAIDZ1',raidz2:'RAIDZ2',raidz3:'RAIDZ3'}[k]+' · min '+C.raid[k]]),'mirror');
 const ashift=select([['12','12 (4K sectors, most disks)'],['13','13 (8K, some SSDs)'],['9','9 (512-byte sectors)']],'12');const comp=select(C.compression.map(x=>[x,x]),'lz4');
 const storage=input('checkbox');storage.checked=true;const disks=n('div','pm-disks');const confirm=input('text',{placeholder:'Type the pool name'});const out=n('div','pm-out');
 const go=ch(n('button','button','Create pool'));go.type='button';
 const drawDisks=()=>{const d=C.nodes[node.value]||{disks:[]};disks.replaceChildren(...(d.disks.length?d.disks.map(x=>{const c=input('checkbox');c.value=x.devpath;return add(n('label',''),c,n('span','',x.devpath+' · '+gb(x.size)+' · '+(x.model||x.type||'')+(x.health&&x.health!=='PASSED'&&x.health!=='OK'?' · SMART '+x.health:'')));}):[n('span','muted',d.error||'No unused disk on this node.')]));};
 node.addEventListener('change',drawDisks);drawDisks();
 go.addEventListener('click',()=>{const devs=[...disks.querySelectorAll('input:checked')].map(c=>c.value);
  if(confirm.value!==name.value){say(out,'Type the pool name to confirm.','pm-bad');return;}
  change({action:'zfs_create',node:node.value,name:name.value,raidlevel:raid.value,devices:devs,ashift:+ashift.value,compression:comp.value,add_storage:storage.checked,confirm:confirm.value},out,()=>refresh());});
 box.append(card('Create a ZFS pool','Uses only disks Proxmox reports as unused. Everything on the chosen disks is erased.',tokenNotice(),
  add(n('div','pm-form'),add(n('div','pm-row'),field('Node',node),field('Pool name',name)),field('Disks',disks),add(n('div','pm-row'),field('Layout',raid),field('ashift',ashift),field('Compression',comp)),
   add(n('label',''),add(n('span',''),storage,' Add as Proxmox VE storage (for guest disks)')),field('Confirm',confirm),add(n('div','pm-row'),go),out)));
 // destroy
 const pools=(H&&H.pools||[]).filter(p=>p.name!=='rpool');const which=select([['','Choose a pool…'],...pools.map(p=>[p.node+'/'+p.name,p.node+' / '+p.name+' · '+gb(p.size)+' · '+p.health])]);
 const conf2=input('text',{placeholder:'Type node/pool'});const out2=n('div','pm-out');const del=ch(n('button','button secondary pm-danger','Destroy pool'));del.type='button';
 del.addEventListener('click',()=>{if(!which.value){say(out2,'Choose a pool.','pm-bad');return;}if(conf2.value!==which.value){say(out2,'Type '+which.value+' to confirm.','pm-bad');return;}const [nd,pl]=which.value.split('/');
  change({action:'zfs_destroy',node:nd,name:pl,confirm:conf2.value},out2,()=>refresh());});
 box.append(card('Destroy a ZFS pool','Refused while the pool holds guest disks. The boot pool (rpool) is never offered. Removes the storage entry and wipes the disks. Needs Proxmox VE 8 or later.',tokenNotice(),
  add(n('div','pm-form'),field('Pool',which),field('Confirm',conf2),add(n('div','pm-row'),del),out2)),
  card('Scrubs and disk replacement','Proxmox VE has no API for these. On the node: zpool scrub POOL, and zpool replace POOL OLD NEW after fitting a new disk. ZFS pools shows the results.'));
 return box;}
// ------------------------------------------------------------------ VLAN networks
function vlanView(){const box=n('div','pm-grid');const zones=(NW&&NW.sdn&&NW.sdn.zones||[]).filter(z=>z.type==='vlan'||z.type==='qinq');
 const vlan=input('number',{min:1,max:4094,placeholder:'30'});const vnet=input('text',{placeholder:'vlan30',maxlength:8});const alias=input('text',{placeholder:'Servers',maxlength:40});
 const zone=select([...zones.map(z=>[z.zone,z.zone+' (VLAN zone on '+(z.bridge||'?')+')']),['__new','New VLAN zone…']]);const zname=input('text',{placeholder:'vlans',maxlength:8});
 const bridges=[...new Set((NW&&NW.bridges||[]).filter(b=>b.vlan_aware).map(b=>b.name))];const bridge=select(bridges.length?bridges.map(b=>[b,b]):[['vmbr0','vmbr0']]);
 const newz=add(n('div','pm-row'),field('New zone name',zname),field('On bridge (VLAN aware, on every node)',bridge));const sync=()=>{newz.hidden=zone.value!=='__new';};zone.addEventListener('change',sync);sync();
 vlan.addEventListener('input',()=>{if(!vnet.dataset.touched&&vlan.value)vnet.value='vlan'+vlan.value;});vnet.addEventListener('input',()=>vnet.dataset.touched='1');
 const confirm=input('text',{placeholder:'Type the VNet name'});const out=n('div','pm-out');const go=ch(n('button','button','Create VLAN network'));go.type='button';
 go.addEventListener('click',()=>{if(confirm.value!==vnet.value){say(out,'Type the VNet name to confirm.','pm-bad');return;}const nz=zone.value==='__new';
  change({action:'vlan_create',vlan:+vlan.value,vnet:vnet.value,alias:alias.value,zone:nz?zname.value:zone.value,bridge:nz?bridge.value:undefined,confirm:confirm.value},out,()=>refresh());});
 box.append(card('Create a VLAN network','Adds an SDN VNet with this VLAN tag (and a VLAN zone when needed), then applies SDN. Guests can then pick it as their bridge. Host interfaces are not edited, so node connectivity is not touched. The alias becomes the VLAN label.',tokenNotice(),
  add(n('div','pm-form'),add(n('div','pm-row'),field('VLAN ID',vlan),field('VNet name',vnet),field('Alias / label',alias)),field('Zone',zone),newz,field('Confirm',confirm),add(n('div','pm-row'),go),out)));
 const vnets=NW&&NW.sdn&&NW.sdn.vnets||[];const which=select([['','Choose a VNet…'],...vnets.map(v=>[v.vnet,v.vnet+' · VLAN '+(v.tag??'?')+(v.alias?' · '+v.alias:'')])]);
 const conf2=input('text',{placeholder:'Type the VNet name'});const out2=n('div','pm-out');const del=ch(n('button','button secondary pm-danger','Delete VNet'));del.type='button';
 del.addEventListener('click',()=>{if(!which.value||conf2.value!==which.value){say(out2,'Choose a VNet and type its name.','pm-bad');return;}change({action:'vlan_delete',vnet:which.value,confirm:conf2.value},out2,()=>refresh());});
 box.append(card('Delete a VLAN network','Refused while any guest NIC uses the VNet. Applies SDN afterwards.',tokenNotice(),add(n('div','pm-form'),field('VNet',which),field('Confirm',conf2),add(n('div','pm-row'),del),out2)));
 return box;}
// ------------------------------------------------------------------ cluster wizards
let wiz='create';
function clusterView(){const box=n('div','');const tabs=n('div','pm-tabs');
 for(const [k,t] of [['create','Create a cluster'],['join','Join a node'],['qdevice','Add a QDevice']]){const b=n('button','button secondary',t);b.type='button';b.setAttribute('aria-pressed',String(wiz===k));b.addEventListener('click',()=>{wiz=k;render();});tabs.append(b);}
 const f={};const rows=[];const res=n('div','');
 if(wiz==='create'){f.name=input('text',{placeholder:'cluster1',maxlength:15});rows.push(field('Cluster name',f.name));}
 if(wiz==='join'){f.node=input('text',{placeholder:'pve4'});f.address=input('text',{placeholder:'192.0.2.14'});f.domain=input('text',{placeholder:'example.com (optional, for the DNS check)'});rows.push(add(n('div','pm-row'),field('New node name',f.node),field('Its address',f.address),field('DNS domain',f.domain)));}
 if(wiz==='qdevice'){f.address=input('text',{placeholder:'192.0.2.50 or qdev.example.com'});rows.push(field('QDevice host',f.address));}
 if(wiz!=='qdevice'){f.link0=input('text',{placeholder:'corosync link0 address (optional)'});f.link1=input('text',{placeholder:'second corosync network (recommended)'});rows.push(add(n('div','pm-row'),field('link0',f.link0),field('link1',f.link1)));}
 const go=n('button','button','Check and prepare');go.type='button';const out=n('div','pm-out');
 go.addEventListener('click',async()=>{say(out,'Checking…');res.replaceChildren();const q=new URLSearchParams({kind:wiz});for(const[k,i]of Object.entries(f))if(i.value.trim())q.set(k,i.value.trim());
  try{const p=await get('cluster-plan?'+q);say(out,p.ready?'Ready: run the commands below in order.':'Fix the open points first, then check again.',p.ready?'pm-good':'');
   const ul=n('ul','pm-checks');for(const c of p.checks)ul.append(add(n('li',''),n('span',c.ok?'pm-ok':'pm-no',c.ok?'✓':'!'),add(n('span','',c.text),c.fix?n('small','',c.fix):null)));
   res.replaceChildren(ul,...p.commands.map(c=>cmd(c.text,c.where)),n('p','muted',p.note));}catch(e){say(out,e.message,'pm-bad');}});
 box.append(tabs,card({create:'Create a cluster',join:'Join a node to the cluster',qdevice:'Add a QDevice (tie-breaker vote)'}[wiz],
  {create:'For a single node HyperX RMM is connected to. Checks its address, DNS and time, then gives the pvecm create command.',join:'Checks that the new node’s name and address are free, resolve both ways and sit in the cluster network, and that the cluster is healthy and quorate. Then gives the commands for the new node.',qdevice:'For clusters with an even number of nodes (two in particular). Gives the commands for the QDevice host and the nodes.'}[wiz],
  add(n('div','pm-form'),...rows,add(n('div','pm-row'),go),out),res));
 return box;}
// ------------------------------------------------------------------ management token
function tokenView(){const box=n('div','pm-grid');if(!M){box.append(n('p','empty','Loading…'));return box;}
 const st=M.configured?add(n('p',''),'Saved: ',n('b','',M.token_id),M.missing?' · '+(Object.entries(M.missing).filter(([,v])=>v.length).map(([k,v])=>k.toUpperCase()+' needs '+v.join(', ')).join(' · ')||'every change is allowed'):''):n('p','','Not set up: ZFS and VLAN changes are refused until it is.');
 const tid=input('text',{placeholder:M.commands.token});tid.value=M.token_id||M.commands.token;const sec=input('password',{placeholder:'Token secret (8-4-4-4-12)',autocomplete:'off'});
 const out=n('div','pm-out');const save=ch(n('button','button','Test and save'));save.type='button';save.addEventListener('click',()=>change({action:'manage_setup',token_id:tid.value.trim(),secret:sec.value.trim()},out,()=>{sec.value='';refresh();}));
 const forget=ch(n('button','button secondary pm-danger','Remove from HyperX RMM'));forget.type='button';forget.hidden=!M.configured;forget.addEventListener('click',()=>change({action:'manage_forget'},out,()=>refresh()));
 box.append(card('Management token','HyperX RMM’s everyday Proxmox token can change nothing on the nodes. ZFS and VLAN changes use this second token, with the '+M.commands.role+' role ('+M.commands.privileges+'). It cannot manage users, permissions, consoles or VMs.',st,
  cmd(M.commands.create,'Create it: on any node, Datacenter › Shell (as root), paste and copy the token value it prints'),cmd(M.commands.update,'Bring an existing role up to date'),
  add(n('div','pm-form'),add(n('div','pm-row'),field('Token ID',tid),field('Secret',sec)),add(n('div','pm-row'),save,forget),out)));
 return box;}
function render(){const root=$('pm-body');if(!root)return;const tabs=n('div','pm-tabs');
 for(const [k,t] of [['zfs','ZFS pools'],['vlan','VLAN networks'],['cluster','Cluster wizards'],['token','Management token']]){const b=n('button','button secondary',t);b.type='button';b.setAttribute('aria-pressed',String(tab===k));b.addEventListener('click',()=>{tab=k;render();});tabs.append(b);}
 root.replaceChildren(tabs,{zfs:zfsView,vlan:vlanView,cluster:clusterView,token:tokenView}[tab]());}
async function refresh(){const st=$('pm-state');try{[M,C]=await Promise.all([get('manage'),get('zfs-candidates')]);if(st)st.textContent=M.configured?'Management token set up':'Management token not set up';}
 catch(e){const root=$('pm-body');if(st)st.textContent='Not available';if(root){const p=add(n('div','panel empty'),n('p','',e.message));root.replaceChildren(p);}return;}
 try{H=await get('health');}catch{H=null;}try{NW=await get('networks');}catch{NW=null;}render();}
function tick(){if(location.hash==='#pve-manage'&&!loaded){loaded=true;render();refresh();}}
window.addEventListener('hashchange',tick);tick();
})();
