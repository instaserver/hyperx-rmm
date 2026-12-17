/* HyperX RMM Proxmox networks & VLANs 1.0: bridges, VLAN-aware bridges and VLAN interfaces per node, SDN VNets, every
   guest NIC (MAC, bridge, VLAN, addresses) and, when UniFi Network is set up, how UniFi sees each NIC and which VLANs
   one side has and the other lacks. VLAN labels are the only thing saved from here (Proxmox permission). Every value
   is rendered as text (CSP: no inline script). Self-contained: it fills #pve-networks wherever that section lives. */
(()=>{'use strict';const $=id=>document.getElementById(id);if(!$('pve-networks'))return;
const n=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
const add=(p,...c)=>{p.append(...c.filter(x=>x!==null&&x!==undefined&&x!==false));return p;};
const when=t=>Number.isFinite(t)?new Date(t*1000).toLocaleString([], {dateStyle:'medium',timeStyle:'short'}):'—';
const chip=(t,warn)=>n('span','pn-chip'+(warn?' pn-warn':''),t);
let D=null,err=null,busy=false,at=0,vlanFilter='',edit=null;
async function load(force){if(busy)return;busy=true;
 try{const r=await fetch('/api/proxmox/networks'+(force?'?force=1':''),{credentials:'same-origin',cache:'no-store'});let d={};try{d=await r.json();}catch{}
  if(r.status===401){location.replace('/auth/');return;}
  if(!r.ok){err=d.error||('Request failed ('+r.status+')');D=null;}else if(d.configured===false){err='Proxmox VE is not connected.';D=null;}else{D=d;err=null;}}
 catch(e){err='HyperX RMM cannot reach the Proxmox connector.';}finally{busy=false;at=Date.now();render();}}
async function saveLabel(vlan,label,out){out.textContent='Saving…';
 try{const r=await fetch('/api/proxmox',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-HX-Proxmox':'1'},body:JSON.stringify({action:'net_label',vlan,label})});
  let d={};try{d=await r.json();}catch{}if(!r.ok)throw Error(d.error||(r.status===403?'Your role cannot change Proxmox settings':'HTTP '+r.status));edit=null;await load(true);}
 catch(e){out.textContent=e.message;}}
function kpi(label,value,detail,level){const c=n('article','card kpi');if(level)c.dataset.level=level;add(c,n('div','label',label),n('div','value',value),n('div','detail',detail));return c;}
function table(head,rows){const w=n('div','tablewrap'),t=n('table'),h=n('tr');for(const x of head)h.append(n('th','',x));t.append(add(n('thead'),h));const b=n('tbody');
 for(const r of rows){const tr=n('tr');for(const c of r){const td=n('td');if(c instanceof Node)td.append(c);else td.textContent=c===null||c===undefined||c===''?'—':String(c);tr.append(td);}b.append(tr);}t.append(b);w.append(t);return w;}
function finding(f){const d=n('details','ph-item');d.dataset.level=f.severity;const s=n('summary','ph-row');
 add(s,n('span','ph-sev',{critical:'Critical',warning:'Warning',info:'Recommendation'}[f.severity]),n('span','ph-subject',f.subject),n('span','ph-title',f.title),n('span','ph-areaname','Networks'));
 const b=n('div','ph-detail');if(f.detail)b.append(n('p','',f.detail));if(f.fix)b.append(add(n('div','ph-fix'),n('h4','','What to do'),n('p','',f.fix)));d.append(s,b);return d;}
function labelCell(v){const box=n('span','pn-label');
 if(edit===v.vlan){const i=n('input');i.value=v.label||v.name||'';i.maxLength=40;i.setAttribute('aria-label','Label for VLAN '+v.vlan);const ok=n('button','button pn-small','Save');ok.type='button';
  const no=n('button','button secondary pn-small','Cancel');no.type='button';const out=n('span','pn-muted');ok.addEventListener('click',()=>saveLabel(v.vlan,i.value,out));no.addEventListener('click',()=>{edit=null;render();});
  i.addEventListener('keydown',e=>{if(e.key==='Enter')saveLabel(v.vlan,i.value,out);if(e.key==='Escape'){edit=null;render();}});add(box,i,ok,no,out);setTimeout(()=>i.focus(),0);return box;}
 add(box,n('span','',v.name||'—'),v.label?null:(v.name?n('span','pn-muted','(from '+(v.unifi.length?'UniFi':'SDN')+')'):null));
 const b=n('button','button secondary pn-small',v.label?'Rename':'Label');b.type='button';b.setAttribute('data-hx-change','');b.addEventListener('click',()=>{edit=v.vlan;render();});box.append(b);return box;}
function render(){const root=$('pn-body');if(!root)return;const st=$('pn-state');
 if(err){if(st)st.textContent='Not available';const p=add(n('div','panel empty'),n('p','',err));if(/not connected/.test(err)){const a=n('a','button','Connect Proxmox…');a.href='#int-proxmox';p.append(a);}root.replaceChildren(p);return;}
 if(!D){if(st)st.textContent='Loading…';return;}
 if(st)st.textContent='Read '+when(D.generated)+(D.cached?' · cached':'');
 const c=D.counts,u=D.unifi,bad=D.findings.filter(f=>f.severity!=='info');
 const kp=add(n('div','kpis pn-kpis'),kpi('VLANs in use',c.vlans,D.untagged_guests+' guests also untagged',null),kpi('Bridges',c.bridges,'across '+new Set(D.bridges.map(b=>b.node)).size+' nodes',null),
  kpi('Guest NICs',c.nics,c.guests+' guests',null),kpi('Identified',c.nics?Math.round(100*c.identified/c.nics)+'%':'—',c.identified+' NICs with an address','healthy'),
  kpi('UniFi cross-check',u.connected?(u.stale?'Stale':'On'):'Off',u.connected?u.clients+' clients · '+u.networks+' networks · '+when(u.at):'Add UniFi Network under Integrations',u.connected?(u.stale?'warning':'healthy'):null),
  kpi('Problems',bad.length,'critical and warnings',D.findings.some(f=>f.severity==='critical')?'critical':bad.length?'warning':'healthy'));
 const again=n('button','button secondary','Read again');again.type='button';again.addEventListener('click',()=>load(true));
 const parts=[kp,add(n('div','pn-controls'),again)];
 if(D.findings.length)parts.push(add(n('div','sectionhead'),n('h2','','Findings'),n('span','',D.findings.length+' found')),add(n('div','ph-list'),...D.findings.map(finding)));
 // VLANs
 const vrows=D.vlans.map(v=>{const show=n('button','linkish',String(v.guests));show.type='button';show.disabled=!v.guests;show.addEventListener('click',()=>{vlanFilter=String(v.vlan);render();$('pn-guests-head')?.scrollIntoView({behavior:'smooth'});});
  return [n('span','pn-vlan',v.vlan),labelCell(v),add(n('span',''),...v.bridges.map(b=>chip(b)),...v.interfaces.map(i=>chip(i))),add(n('span',''),...v.sdn.map(s=>chip(s))),
   u.connected?(v.unifi.length?add(n('span',''),...v.unifi.map(x=>chip(x))):chip('not in UniFi',v.guests>0)):'—',show];});
 parts.push(add(n('div','sectionhead'),n('h2','','VLANs'),n('span','','Labels are shown on every guest NIC; UniFi network names are used until you set one')),
  add(n('div','panel'),D.vlans.length?table(['VLAN','Name','Proxmox bridges and interfaces','SDN VNets','UniFi network','Guests'],vrows):n('p','empty','No VLAN in use: every guest NIC is untagged.')));
 // bridges
 const brows=D.bridges.map(b=>[n('span','pn-mono',b.name),b.node,b.vlan_aware?'VLAN aware'+(b.vids?' ('+b.vids+')':''):'Not VLAN aware',b.ports,b.address,b.comment]);
 const ifrows=D.vlan_interfaces.map(i=>[n('span','pn-mono',i.name),i.node,'VLAN '+(i.vlan??'?'),i.device,i.address,i.comment]);
 parts.push(add(n('div','sectionhead'),n('h2','','Bridges and VLAN interfaces'),n('span','','From System > Network on each node')),add(n('div','panel'),table(['Interface','Node','VLANs','Ports / device','Address','Comment'],brows.concat(ifrows))));
 if(D.sdn.vnets.length)parts.push(add(n('div','sectionhead'),n('h2','','SDN VNets')),add(n('div','panel'),table(['VNet','Alias','Zone','VLAN tag'],D.sdn.vnets.map(v=>[n('span','pn-mono',v.vnet),v.alias,v.zone,v.tag]))));
 // guest NICs
 const q=n('input');q.type='search';q.id='pn-search';q.placeholder='Guest, MAC, address, bridge…';q.setAttribute('aria-label','Filter guest NICs');q.value=(root.querySelector('#pn-search')||{}).value||'';
 const vs=n('select');vs.setAttribute('aria-label','VLAN');for(const [val,t] of [['','Every VLAN'],['0','Untagged'],...D.vlans.map(v=>[String(v.vlan),'VLAN '+v.vlan+(v.name?' · '+v.name:'')])]){const o=n('option','',t);o.value=val;vs.append(o);}vs.value=vlanFilter;
 const list=n('div','panel');const draw=()=>{vlanFilter=vs.value;const t=q.value.trim().toLowerCase();const rows=[];
  for(const g of D.guests)for(const x of g.nics){if(vlanFilter!==''&&String(x.vlan||0)!==vlanFilter)continue;
   const hay=[g.vmid,g.name,g.node,x.mac,x.bridge,x.vlan,(x.ips||[]).join(' '),x.unifi&&x.unifi.name,x.unifi&&x.unifi.ip,x.unifi&&x.unifi.uplink].join(' ').toLowerCase();if(t&&!hay.includes(t))continue;
   rows.push([g.vmid+' '+(g.name||''),g.node,x.nic+(x.model?' ('+x.model+')':''),n('span','pn-mono',x.mac||'—'),x.bridge+(x.vnet?' (VNet)':''),
    x.vlan?add(n('span',''),n('span','pn-vlan',x.vlan),x.vlan_label?n('span','pn-muted',' '+x.vlan_label):null):'untagged',(x.ips||[]).join(', ')||(g.status==='running'?'—':'stopped'),
    x.unifi?[x.unifi.name,x.unifi.ip,x.unifi.uplink&&('via '+x.unifi.uplink)].filter(Boolean).join(' · '):(u.connected?(g.status==='running'?'not seen':'—'):'—'),
    [x.firewall?'firewall':'',x.link_down?'disconnected':'',x.trunks?'trunks '+x.trunks.join(','):''].filter(Boolean).join(' · ')]);}
  list.replaceChildren(rows.length?table(['Guest','Node','NIC','MAC','Bridge','VLAN','Addresses','UniFi','Options'],rows):n('p','empty','No guest NIC matches.'));};
 q.addEventListener('input',draw);vs.addEventListener('change',draw);draw();
 const gh=add(n('div','sectionhead'),n('h2','','Guest network devices'),n('span','','Addresses from the QEMU guest agent or the container; UniFi by MAC address'));gh.id='pn-guests-head';
 parts.push(gh,add(n('div','pn-controls'),q,vs),list,n('p','muted','Read-only towards Proxmox VE and UniFi. Only VLAN labels are saved, in HyperX RMM.'+(D.unreadable&&D.unreadable.length?' Not readable with the current token: '+D.unreadable.slice(0,5).join(', ')+(D.unreadable.length>5?' …':'')+'.':'')));
 root.replaceChildren(...parts);}
function tick(){if(location.hash==='#pve-networks'&&!document.hidden&&(!D&&!err||Date.now()-at>120000))load(false);}
window.addEventListener('hashchange',tick);document.addEventListener('visibilitychange',tick);setInterval(tick,30000);tick();
})();
