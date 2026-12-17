// HyperX RMM Proxmox 2.0.0 (port of HyperX Ops Proxmox 1.0.0-1.4.0): Proxmox VM status, snapshots, Backup now,
// recent backups and Verify Backup Now (newest backup never verified by Proxmox Backup Server) on the device page; VM and open-snapshot badges in All Devices (refreshed every 12 s); Proxmox VMs
// without the agent in All Devices, with Install Agent. Connecting Proxmox is done in the wizard (pxsetup.js).
(()=>{'use strict';
const $=id=>document.getElementById(id);
const HOSTRE=/^#device\/([A-Za-z0-9][A-Za-z0-9-]{0,63})\/(agents|agents-windows|agents-linux)$/;
let detail=null,detailHost=null,loading=false,vms=null,vmsAt=0,status=null,pollTimer=null;
function el(tag,attrs,...kids){const e=document.createElement(tag);for(const[k,v]of Object.entries(attrs||{})){if(v==null||v===false)continue;if(k==='class')e.className=v;else if(k==='text')e.textContent=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else e.setAttribute(k,v===true?'':v);}for(const k of kids)if(k!=null&&k!==false)e.append(k);return e;}
function bytes(n){if(typeof n!=='number')return '—';const u=['B','KB','MB','GB','TB'];let i=0;while(n>=1024&&i<u.length-1){n/=1024;i++;}return (n>=10||i===0?Math.round(n):n.toFixed(1))+' '+u[i];}
function dur(s){if(typeof s!=='number'||s<=0)return '—';const d=Math.floor(s/86400),h=Math.floor(s%86400/3600),m=Math.floor(s%3600/60);return d?`${d}d ${h}h`:h?`${h}h ${m}m`:`${m}m`;}
function when(t){return typeof t==='number'?new Date(t*1000).toLocaleString([], {dateStyle:'medium',timeStyle:'short'}):'—';}
async function api(path){const r=await fetch('/api/proxmox/'+path,{credentials:'same-origin',cache:'no-store'});let d={};try{d=await r.json();}catch{}if(r.status===401){location.replace('/auth/');throw Error('Signed out');}if(!r.ok)throw Error(d.error||('Request failed ('+r.status+')'));return d;}
async function post(body){const r=await fetch('/api/proxmox',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-HX-Proxmox':'1'},body:JSON.stringify(body)});let d={};try{d=await r.json();}catch{}if(!r.ok)throw Error(d.error||(r.status===403?'Refused (403): use HyperX RMM from an administrator workstation':'Request failed ('+r.status+')'));return d;}
const statusTone={running:'good',stopped:'muted',paused:'warn',suspended:'warn'};

// ------------------------------------------------------------------ device page card
function panel(){let p=$('px-panel');if(p)return p;const host=document.querySelector('[data-hd-panel="summary"]');if(!host)return null;p=el('article',{class:'panel hd-panel px-panel',id:'px-panel','aria-live':'polite'});const k=$('hd-kpis');if(k&&k.parentNode===host)k.after(p);else host.prepend(p);return p;}
function ch(...b){for(const x of b)if(x)x.setAttribute('data-hx-change','');return b;} // HX RMM READ-ONLY 1.0.0: hidden from Read-only users
 function head(title,...right){return el('div',{class:'px-head'},el('h2',{text:title}),el('div',{class:'px-actions'},...right));}
function note(text,cls){return el('p',{class:'px-note'+(cls?' '+cls:''),text});}
function button(text,fn,cls,title){return el('button',{type:'button',class:'button '+(cls||'secondary')+' px-btn',text,title,onclick:fn});}
function render(){const p=panel();if(!p)return;const d=detail;p.replaceChildren();
 // Proxmox is optional: on installs without it, devices show no Proxmox card at all (not a "connector not running" error).
 const off=document.body.classList.contains('hx-no-proxmox');p.hidden=d?(d.configured===false||!!d.error&&off):off;if(p.hidden)return;
 if(!d){p.append(head('Proxmox VM'),note('Loading…'));return;}
 if(d.error){p.append(head('Proxmox VM',button('Retry',()=>load(true))),note(d.error,'px-bad'));return;}
 if(!d.configured){p.append(head('Proxmox VM',el('a',{class:'button px-btn',href:'#int-proxmox',text:'Connect Proxmox…'})),note('Connect HyperX RMM to Proxmox to see this host’s VM status, take snapshots (also automatically before patching) and back it up.'));return;}
 const vm=d.vm;
 if(!vm){const msg={not_a_vm:'Marked as not a Proxmox VM.',ambiguous:`More than one Proxmox VM is named ${d.host}. Pick the right one.`,missing:'The linked VM no longer exists in Proxmox. Pick another one.',none:`No Proxmox VM named ${d.host}. If this host is a VM with another name, link it here.`}[d.match]||'Not linked to a Proxmox VM.';
  const sel=el('select',{class:'px-select','aria-label':'Proxmox VM'},el('option',{value:'',text:'Choose a VM…'}),...(d.candidates||[]).map(c=>el('option',{value:String(c.vmid),text:`${c.vmid} · ${c.name||'(no name)'} · ${c.node}${c.type==='lxc'?' · container':''}`})));
  const right=d.match==='not_a_vm'?[button('Undo',()=>act({action:'link',host:d.host,vmid:'auto'}))]:[button('Not a VM',()=>act({action:'link',host:d.host,vmid:0}),'secondary','Stop suggesting a VM for this host')];
  p.append(head('Proxmox VM',...ch(...right,button('Settings',()=>openSetup()))),note(msg));
  if(d.match!=='not_a_vm')p.append(el('div',{class:'px-link'},sel,button('Link',()=>{if(sel.value)act({action:'link',host:d.host,vmid:Number(sel.value)});},'')));
  return;}
 const tone=statusTone[vm.status]||'muted',running=(d.jobs||[]).filter(j=>j.state==='running'),failed=(d.jobs||[]).filter(j=>j.state==='failed');
 // A verification runs on the backup server and does not touch the VM: snapshots and backups stay available meanwhile.
 const busy=running.filter(j=>j.kind!=='verify'),verifying=running.find(j=>j.kind==='verify');
 const snapBtn=button(busy.length?'Working…':'Take snapshot',()=>snapshotForm(),'',vm.template?'Templates cannot be snapshotted here':'Disk snapshot without RAM state');snapBtn.disabled=!!busy.length||vm.template||!!vm.lock;
 const allBtn=button('Delete all snapshots',()=>deleteAll(d),'secondary px-danger','Delete every snapshot of this VM');allBtn.disabled=!!busy.length||!(d.snapshots||[]).length||!!vm.lock;
 const bk=d.backup||{},bkBtn=button('Backup now',()=>backupNow(d),'',bk.allowed?`Back up to ${bk.storage}`:(bk.missing&&bk.missing.length?'The Proxmox token needs '+bk.missing.join(' and '):bk.error||'No backup storage'));bkBtn.disabled=!!busy.length||!bk.allowed||vm.template||!!vm.lock;
 const vf=bk.verify,vfBtn=vf?button(verifying?'Verifying…':'Verify Backup Now',()=>verifyNow(d),'',vf.allowed?`Verify the backup of ${when(vf.time)} on Proxmox Backup Server`:(vf.missing&&vf.missing.length?'The Proxmox Backup Server token needs '+vf.missing.join(' and '):vf.error||'Cannot verify from here')):null;
 if(vfBtn)vfBtn.disabled=!!running.length||!vf.allowed;
 p.append(head('Proxmox VM',...ch(snapBtn,bkBtn,vfBtn,allBtn,d.match==='manual'?button('Unlink',()=>act({action:'link',host:d.host,vmid:'auto'}),'secondary','Go back to matching by name'):null,button('Settings',()=>openSetup()))));
 const cpu=typeof vm.cpu==='number'?Math.round(vm.cpu*100)+'%':'—',mem=vm.maxmem?`${bytes(vm.mem)} / ${bytes(vm.maxmem)}`:'—';
 p.append(el('dl',{class:'px-facts'},
  el('div',{},el('dt',{text:'Status'}),el('dd',{},el('span',{class:'px-pill px-'+tone,text:vm.status+(vm.lock?' · '+vm.lock:'')}))),
  el('div',{},el('dt',{text:vm.type==='lxc'?'Container':'VM'}),el('dd',{text:`${vm.vmid} · ${vm.name||'—'}`})),
  el('div',{},el('dt',{text:'Node'}),el('dd',{text:vm.node+(vm.hastate?` · HA ${vm.hastate}`:'')})),
  el('div',{},el('dt',{text:'Uptime'}),el('dd',{text:vm.status==='running'?dur(vm.uptime):'—'})),
  el('div',{},el('dt',{text:'CPU'}),el('dd',{text:vm.maxcpu?`${cpu} of ${vm.maxcpu}`:cpu})),
  el('div',{},el('dt',{text:'Memory'}),el('dd',{text:mem})),
  el('div',{},el('dt',{text:'Last backup'}),el('dd',{text:bk.last?when(bk.last):(bk.storage?'None on '+bk.storage:'—'),title:bk.storage?'On '+bk.storage:null}))));
 if(bk.missing&&bk.missing.length)p.append(note(`Backup now needs more Proxmox rights for the token: ${bk.missing.join(' and ')}. Integrations › Proxmox shows the one command that adds them.`,'px-warn'));
 else if(bk.error)p.append(note('Backup: '+bk.error,'px-warn'));
 if(vf&&vf.missing&&vf.missing.length){p.append(note(`The newest backup (${when(vf.time)}) was never verified. Verify Backup Now needs ${vf.missing.join(' and ')} for the Proxmox Backup Server token (the DatastoreReader role on that datastore). Run this in the backup server shell (Administration › Shell):`,'px-warn'));if(vf.command)p.append(el('pre',{class:'px-cmd',text:vf.command}));}
 else if(vf&&!vf.allowed&&vf.error)p.append(note(`The newest backup (${when(vf.time)}) was never verified. Verify Backup Now: ${vf.error}.`,'px-foot'));
 if(d.match==='name'||d.match==='manual')p.lastChild.title=d.match==='name'?'Matched by VM name':'Linked manually';
 const form=el('form',{class:'px-snapform',id:'px-snapform',hidden:true,onsubmit:e=>{e.preventDefault();const n=$('px-note-in').value.trim();form.hidden=true;act({action:'snapshot',host:d.host,note:n},true);}},
  el('input',{id:'px-note-in',maxlength:'160',placeholder:'Note (optional), e.g. before upgrading SQL','aria-label':'Snapshot note'}),el('button',{type:'submit',class:'button px-btn',text:'Take snapshot'}),button('Cancel',()=>{form.hidden=true;}));
 p.append(form);
 for(const j of running){if(j.kind==='verify'){const pct=typeof j.percent==='number'?j.percent:null;p.append(el('div',{class:'px-progress'},note(`Verifying the backup of ${when(j.backup)} on Proxmox Backup Server… ${pct!=null?pct+'%':''}${j.detail?(pct!=null?' · ':'')+j.detail:''}`,'px-busy'),el('div',{class:'px-bar'},el('span',{style:`width:${pct||0}%`}))));}else if(j.kind==='backup'){const pct=typeof j.percent==='number'?j.percent:null;const row=el('div',{class:'px-progress'},note(`Backing up to ${j.snapshot||'PBS'}… ${pct!=null?pct+'%':''}${j.detail&&pct!=null?' · '+j.detail:''}`,'px-busy'),el('div',{class:'px-bar'},el('span',{style:`width:${pct||0}%`})));p.append(row);}else p.append(note(`${j.kind==='delete'?'Deleting':'Taking'} snapshot ${j.snapshot||''}…`,'px-busy'));}
 for(const j of (d.jobs||[]).filter(j=>j.kind==='backup'&&j.state==='done'))p.append(note(`Backup to ${j.snapshot} finished. ${j.detail||''}`,'px-good'));
 for(const j of (d.jobs||[]).filter(j=>j.kind==='verify'&&j.state==='done'))p.append(note(`Backup of ${when(j.backup)} verified on Proxmox Backup Server. ${j.detail||''}`,'px-good'));
 for(const j of failed)p.append(note(`${j.kind==='delete'?'Delete':j.kind==='backup'?'Backup':j.kind==='verify'?'Verify':'Snapshot'} failed: ${j.error}`,'px-bad'));
 const snaps=d.snapshots||[];
 const table=el('table',{class:'px-snaps'},el('thead',{},el('tr',{},el('th',{text:'Snapshot'}),el('th',{text:'Taken'}),el('th',{text:'Description'}),el('th',{text:''}))),
  el('tbody',{},...snaps.map(s=>el('tr',{},el('td',{},el('span',{class:'px-mono',text:s.name+(s.vmstate?' (with RAM)':'')}),autoNote(s)),el('td',{text:when(s.time)}),el('td',{class:'px-desc',text:s.description||'—',title:s.description||null}),
   el('td',{class:'px-rowact'},s.ours?el('button',{type:'button',class:'px-x',title:'Delete this snapshot in Proxmox','aria-label':'Delete snapshot '+s.name,text:'✕',disabled:!!running.length||null,onclick:async()=>{if(await ask('Delete this snapshot?',[note(`${s.name} of VM ${vm.vmid} (${vm.name}) is deleted in Proxmox. This cannot be undone.`)],'Delete snapshot'))act({action:'delete',host:d.host,name:s.name},true);}}):'')))));
 p.append(snaps.length?el('div',{class:'px-tablewrap'},table):note('No snapshots yet.'));
 if(bk.storage){const rb=bk.recent||[],vt={ok:['Verified','good'],failed:['Verify failed','bad']};
  const btable=el('table',{class:'px-snaps px-backups'},el('thead',{},el('tr',{},el('th',{text:`Backup on ${bk.storage}`}),el('th',{text:'Size'}),el('th',{text:'Verified'}),el('th',{text:'Note'}))),
   el('tbody',{},...rb.map(b=>{const v=verifying&&verifying.backup===b.time&&!b.verified?['Verifying…','warn']:vt[b.verified]||[b.verified?b.verified:'Not yet','muted'];return el('tr',{},el('td',{},el('span',{text:when(b.time)}),b.protected?el('span',{class:'px-tag',text:'protected',title:'Protected in Proxmox: not removed by pruning'}):''),el('td',{text:bytes(b.size)}),el('td',{},el('span',{class:'px-pill px-'+v[1],text:v[0]})),el('td',{class:'px-desc',text:b.notes||'—',title:b.notes||null}));})));
  p.append(rb.length?el('div',{class:'px-tablewrap px-backwrap'},btable):note(`No backups of this VM on ${bk.storage} yet.`));
  if((bk.count||0)>rb.length)p.append(note(`Showing the newest ${rb.length} of ${bk.count} backups. The rest are in Proxmox › ${bk.storage}.`,'px-foot'));}
 p.append(note(`Snapshot before patching: ${d.prepatch?`on, keeps ${d.keep===1?'1 snapshot':'the newest '+d.keep}, ${d.cleanup?`deleted ${d.cleanup>=60&&d.cleanup%60===0?(d.cleanup/60)+(d.cleanup===60?' hour':' hours'):d.cleanup+' minutes'} after the update`:'not deleted automatically'}`:'off'}. Rollback to a snapshot is done in Proxmox.`,'px-foot'));}
function autoNote(s){if(s.auto_delete)return el('small',{class:'px-auto'+(s.auto_error?' px-warn':''),text:`Deletes automatically at ${new Date(s.auto_delete*1000).toLocaleTimeString([], {hour:'numeric',minute:'2-digit'})}${new Date(s.auto_delete*1000).toDateString()!==new Date().toDateString()?' '+new Date(s.auto_delete*1000).toLocaleDateString():''}${s.auto_error?' (last try failed, retrying)':''}`,title:s.auto_error||s.auto_reason||null});if(s.auto_reason&&s.auto_reason.startsWith('kept'))return el('small',{class:'px-auto px-warn',text:s.auto_reason[0].toUpperCase()+s.auto_reason.slice(1)});return null;}
async function backupNow(d){const bk=d.backup||{};if(await ask(`Back up VM ${d.vm.vmid} now?`,[note(`${d.vm.name||'The VM'} is backed up to ${bk.storage} in snapshot mode: it keeps running. This can take a while; progress shows in this card.`)],'Start backup',true))act({action:'snapshot',backup:true,host:d.host},true);}
async function verifyNow(d){const vf=(d.backup||{}).verify;if(!vf)return;if(await ask(`Verify the newest backup of VM ${d.vm.vmid}?`,[note(`Proxmox Backup Server reads every chunk of the backup of ${when(vf.time)} on ${vf.datastore||d.backup.storage} and checks it. The VM is not touched. A large backup can take a while; progress and the result show in this card.`)],'Verify backup',true))act({action:'verify',host:d.host,time:vf.time},true);}
async function deleteAll(d){const snaps=d.snapshots||[];if(!snaps.length)return;const list=el('ul',{class:'px-asklist'},...snaps.map(s=>el('li',{},el('span',{class:'px-mono',text:s.name}),el('small',{text:' '+when(s.time)+(s.ours?'':' · made in Proxmox')}))));
 if(await ask(`Delete all ${snaps.length} snapshot${snaps.length>1?'s':''} of VM ${d.vm.vmid}?`,[note(`Every snapshot of ${d.vm.name||'this VM'} is deleted in Proxmox, including ones made there by hand. This cannot be undone.`),list],`Delete ${snaps.length} snapshot${snaps.length>1?'s':''}`))act({action:'delete',all:true,host:d.host,names:snaps.map(s=>s.name)},true);}
function ask(title,body,okText,safe){return new Promise(res=>{let dlg=$('px-ask');if(!dlg){dlg=el('dialog',{id:'px-ask',class:'px-dialog px-askdlg','aria-labelledby':'px-ask-title'});document.body.append(dlg);}
 let answered=false;const done=v=>{if(answered)return;answered=true;dlg.close();res(v);};
 const ok=el('button',{type:'button',class:safe?'button px-btn px-okbtn':'button px-btn px-dangerbtn',text:okText,onclick:()=>done(true)});
 dlg.replaceChildren(el('h2',{id:'px-ask-title',text:title}),...body,el('div',{class:'px-dlgactions'},button('Cancel',()=>done(false)),ok));
 dlg.onclose=()=>done(false);dlg.showModal();ok.focus();});}
function snapshotForm(){const f=$('px-snapform');if(!f)return;f.hidden=false;$('px-note-in').value='';$('px-note-in').focus();}
async function act(body,job){try{const r=await post(body);if(job&&r.id)watch(r.id);await load(true);}catch(e){alertLine(e.message);}}
function alertLine(m){const p=panel();if(!p)return;p.querySelector('.px-err')?.remove();const n=note(m,'px-bad px-err');p.querySelector('.px-head')?.after(n);}
function watch(id){clearTimeout(pollTimer);const tick=async()=>{try{const j=await api('job?id='+encodeURIComponent(id));if(j.state==='running'){if(j.kind==='backup'||j.kind==='verify')load(true,true);pollTimer=setTimeout(tick,j.kind==='backup'||j.kind==='verify'?4000:2000);return;}}catch{}load(true);};pollTimer=setTimeout(tick,1500);}
async function load(force,fromWatch){const m=HOSTRE.exec(location.hash);if(!m)return;const host=m[1].toUpperCase();if(loading&&!force)return;if(host!==detailHost){detail=null;detailHost=host;render();}loading=true;
 try{const d=await api('vm?host='+encodeURIComponent(host));if(host===detailHost){detail=d;if(!fromWatch&&(d.jobs||[]).some(j=>j.state==='running'))watch(d.jobs.find(j=>j.state==='running').id);}}
 catch(e){if(host===detailHost)detail={error:e.message};}finally{loading=false;}
 if(host===detailHost&&!document.activeElement?.closest('#px-panel form, #px-panel select'))render();}

// ------------------------------------------------------------------ All Agents badges
async function loadVms(){if(!$('af-rows')||!/^#agents/.test(location.hash))return;if(Date.now()-vmsAt<10000&&vms)return decorate();vmsAt=Date.now();try{vms=await api('vms');}catch{vms=null;}decorate();resumeWatch();}
function decorate(){const rows=$('af-rows');if(!rows||!vms||!vms.configured)return;renderUnmanaged();for(const a of rows.querySelectorAll('a.hx-device-link')){const td=a.closest('td');if(!td)continue;const h=vms.hosts[a.textContent.trim().toUpperCase()];let b=td.querySelector('.px-badge');if(!h||!h.vmid){td.querySelectorAll('.px-badge').forEach(x=>x.remove());continue;}const text=`VM ${h.vmid} · ${h.status}`;if(!b){b=el('span',{class:'px-badge'});a.after(b);}if(b.textContent!==text){b.textContent=text;b.dataset.tone=statusTone[h.status]||'muted';b.title=`Proxmox ${h.type==='lxc'?'container':'VM'} ${h.vmid} on ${h.node}`;}snapBadge(b,h);}}
function snapBadge(b,h){let s=b.nextElementSibling;if(!s||!s.classList.contains('px-snap')){s=el('span',{class:'px-badge px-snap'});b.after(s);}
 let text,tone,title;const n=h.snapshots;
 if(h.lock==='snapshot'||h.lock==='snapshot-delete'){text=h.lock==='snapshot'?'Snapshotting…':'Deleting snapshot…';tone='warn';title='Proxmox is working on a snapshot of this VM';}
 else if(h.lock==='backup'){text='Backing up…';tone='warn';title='Proxmox is backing up this VM';}
 else if(n==null){text='Snapshots ?';tone='muted';title=h.snapshot_error||'Not checked yet';}
 else if(n===0){text='No snapshot';tone='muted';title='No open snapshot';}
 else{text=n===1?'1 snapshot':`${n} snapshots`;tone=window.hxAlerts?window.hxAlerts.snapshotTone(h.snapshot_time):'warn';title=`Open snapshot${n>1?'s':''}. Newest: ${h.snapshot_newest}${h.snapshot_time?' from '+when(h.snapshot_time):''}`;}
 if(h.snapshot_error&&n!=null)title+=` (last check failed: ${h.snapshot_error})`;
 if(h.snapshot_checked)title+=` · checked ${new Date(h.snapshot_checked*1000).toLocaleTimeString()}`;
 if(s.textContent!==text)s.textContent=text;s.dataset.tone=tone;s.title=title;}


// ------------------------------------------------------------------ 1.4.0 All Devices: Proxmox VMs without the agent
let showHidden=false,installWatch=null;
const STEP_TEXT=['','Creating the agent identity','Registering on the HyperX RMM server','Copying the installer','Running the installer','Linking the VM'];
function unPanel(){let p=$('px-unmanaged');if(p)return p;const rows=$('af-rows');const host=rows&&rows.closest('.af-panel');if(!host)return null;
 p=el('section',{class:'af-panel px-unmanaged',id:'px-unmanaged','aria-live':'polite'});host.after(p);return p;}
function renderUnmanaged(){const u=vms&&vms.unmanaged;const p=unPanel();if(!p)return;if(!u){p.hidden=true;return;}
 if(p.contains(document.activeElement)&&document.activeElement.tagName==='BUTTON'&&!installWatch)return; // do not steal focus while someone is about to click
 const all=u.vms||[],hidden=all.filter(v=>v.hidden&&!v.job),list=all.filter(v=>showHidden||!v.hidden||v.job);
 p.hidden=!all.length;if(!all.length){p.replaceChildren();return;}
 const head=el('div',{class:'px-head'},el('h2',{text:`Proxmox VMs without the HyperX Agent (${all.length-hidden.length})`}),el('div',{class:'px-actions'},
  hidden.length?button(showHidden?'Hide hidden VMs':`Show ${hidden.length} hidden`,()=>{showHidden=!showHidden;renderUnmanaged();},'secondary'):null));
 const rows=list.map(v=>el('tr',{class:v.hidden?'px-hiddenrow':null},
  el('td',{},el('span',{class:'px-mono',text:String(v.vmid)})),
  el('td',{class:'af-host',text:v.name||'(no name)'}),
  el('td',{text:v.type==='lxc'?'Container':'VM'}),
  el('td',{text:v.node}),
  el('td',{},el('span',{class:'px-pill px-'+(statusTone[v.status]||'muted'),text:v.status+(v.lock?' · '+v.lock:'')})),
  el('td',{class:'px-uncell'},...installCell(v))));
 const table=el('table',{class:'af-table px-untable'},el('thead',{},el('tr',{},el('th',{text:'VM ID'}),el('th',{text:'Name'}),el('th',{text:'Type'}),el('th',{text:'Node'}),el('th',{text:'Status'}),el('th',{text:''}))),el('tbody',{},...rows));
 const kids=[head,note('These VMs and containers in Proxmox have no HyperX Agent reporting to HyperX RMM. Install Agent installs it inside the guest through the QEMU guest agent; nothing has to be copied or typed in the VM.')];
 if(u.rights===false)kids.push(note(`Install Agent needs one more Proxmox right for the token (${u.privilege}). The button shows the commands.`,'px-warn'));
 kids.push(el('div',{class:'af-table-wrap'},table));p.replaceChildren(...kids);}
function installCell(v){const j=v.job,out=[];
 if(j&&j.state==='running'){const n=j.step||0;out.push(el('div',{class:'px-progress px-unprog'},note(`Installing${j.host?' as '+j.host:''}… step ${n||1} of 5 · ${j.detail||STEP_TEXT[n]||'Starting'}`,'px-busy'),el('div',{class:'px-bar'},el('span',{style:`width:${Math.max(4,Math.round((n-1)/5*100+10))}%`}))));return out;}
 if(j&&j.state==='done'){out.push(note(j.detail||`Installed as ${j.host}.`,'px-good'));return out;}
 if(j&&j.state==='failed')out.push(note('Install failed: '+j.error,'px-bad px-unerr'));
 const b=button(j&&j.state==='failed'?'Try again':'Install Agent',()=>openInstall(v),'',null);
 if(v.type==='lxc'){b.disabled=true;b.title='Containers: Proxmox cannot run commands inside a container, so install the agent by hand (pct enter '+v.vmid+').';}
 else if(v.status!=='running'){b.disabled=true;b.title='Start the VM first';}
 else if(v.lock){b.disabled=true;b.title='Proxmox is busy with this VM ('+v.lock+')';}
 out.push(el('div',{class:'px-unacts'},b,el('button',{type:'button',class:'px-x px-hide',text:v.hidden?'Unhide':'Hide',title:v.hidden?'Show this VM in the list again':'Hide this VM from the list (for appliances that should not get the agent)',onclick:async()=>{try{await post({action:'snapshot',guest:'hide',vmid:v.vmid,hidden:!v.hidden});vmsAt=0;loadVms();}catch(e){alert(e.message);}}})));
 if(v.type==='lxc')out.push(el('small',{class:'px-unwhy',text:'Container: install by hand'}));
 else if(v.status!=='running')out.push(el('small',{class:'px-unwhy',text:'Start the VM first'}));
 return out;}
function installDialog(){let d=$('px-install');if(!d){d=el('dialog',{id:'px-install',class:'px-dialog','aria-labelledby':'px-install-title'});document.body.append(d);}return d;}
async function openInstall(v){const dlg=installDialog();const title=el('h2',{id:'px-install-title',text:`Install the HyperX Agent on VM ${v.vmid}?`});
 const body=el('div',{class:'px-installbody'},note(`Checking ${v.name||'the VM'} through Proxmox…`,'px-busy'));
 const close=button('Cancel',()=>dlg.close());const acts=el('div',{class:'px-dlgactions'},close);
 dlg.replaceChildren(title,body,acts);if(!dlg.open)dlg.showModal();
 let r;try{r=await post({action:'snapshot',guest:'check',vmid:v.vmid});}catch(e){body.replaceChildren(note(e.message,'px-bad'));acts.replaceChildren(button('Check again',()=>openInstall(v)),button('Close',()=>dlg.close()));return;}
 const facts=el('dl',{class:'px-facts px-installfacts'},el('div',{},el('dt',{text:'VM'}),el('dd',{text:`${r.vmid} · ${r.name||'—'}`})),el('div',{},el('dt',{text:'Node'}),el('dd',{text:r.node})),
  r.os?el('div',{},el('dt',{text:'Guest'}),el('dd',{text:r.os,title:r.os})):null,r.host?el('div',{},el('dt',{text:'Host name'}),el('dd',{text:r.host})):null);
 if(!r.ok){const pr=r.problems[0]||{};title.textContent=`HyperX RMM can’t install the agent on VM ${r.vmid} yet`;
  const kids=[facts,note(pr.text||'Unknown problem','px-warn')];if(pr.fix)kids.push(note(pr.fix));
  if(pr.code==='rights'&&r.rights)kids.push(...rightsBlock(r.rights));
  body.replaceChildren(...kids);acts.replaceChildren(button('Close',()=>dlg.close()),r.type!=='lxc'?button('Check again',()=>openInstall(v),''):null);return;}
 if(r.already){title.textContent=`The agent is already installed on VM ${r.vmid}`;body.replaceChildren(facts,note(`It reports to HyperX RMM as ${r.host}. HyperX RMM links the VM to that host so it shows with its VM badge.`));
  acts.replaceChildren(button('Cancel',()=>dlg.close()),button('Link VM',()=>{dlg.close();startInstall(v);},'px-okbtn'));return;}
 body.replaceChildren(facts,note(`HyperX RMM installs the HyperX Agent for ${r.kind==='windows'?'Windows':'Linux'} inside the VM through the Proxmox QEMU guest agent and waits for its first heartbeat. It appears in All Devices as ${r.host}. This takes one to three minutes; progress shows in this list.`),
  note('The agent creates its own key inside the VM and HyperX RMM registers it directly, so no enrollment key is copied into the VM.','px-foot'));
 const ok=el('button',{type:'button',class:'button px-btn px-okbtn',text:'Install Agent',onclick:()=>{dlg.close();startInstall(v);}});
 acts.replaceChildren(button('Cancel',()=>dlg.close()),ok);ok.focus();}
function rightsBlock(rt){return [note(`Install Agent is part of the ${rt.role||'HyperXRMM'} role, but this role was made before it had ${rt.privilege}. Run on a Proxmox node shell (Datacenter › node › Shell) to update it:`),el('pre',{class:'px-cmd',text:rt.give}),
 note('This right lets the token run commands as root/SYSTEM in VMs through the guest agent. Every HyperX RMM feature uses this one token.','px-foot')];}
async function startInstall(v){try{const j=await post({action:'snapshot',guest:'install',vmid:v.vmid});vmsAt=0;await loadVms();if(j.id)watchInstall(j.id);}catch(e){alert(e.message);}}
function watchInstall(id){clearTimeout(installWatch);const tick=async()=>{let j=null;try{j=await api('job?id='+encodeURIComponent(id));}catch{}
 vmsAt=0;await loadVms();if(j&&j.state==='running'){installWatch=setTimeout(tick,2500);}else{installWatch=null;setTimeout(()=>{vmsAt=0;loadVms();},20000);}};installWatch=setTimeout(tick,1500);}
function resumeWatch(){const u=vms&&vms.unmanaged;if(installWatch||!u)return;const j=(u.vms||[]).map(v=>v.job).find(j=>j&&j.state==='running');if(j)watchInstall(j.id);}

// ------------------------------------------------------------------ settings dialog (connecting is in the wizard)
function dialog(){let d=$('px-setup');if(d)return d;d=el('dialog',{id:'px-setup',class:'px-dialog','aria-labelledby':'px-setup-title'});document.body.append(d);return d;}
async function openSetup(){let s;try{s=await api('status');}catch(e){alertLine(e.message);return;}if(!s.configured){location.hash='#int-proxmox';return;}const dlg=dialog();
 const keep=el('input',{type:'number',min:'1',max:'10',value:String(s.keep||1),class:'px-num','aria-label':'Pre-patch snapshots to keep'});const cleanup=el('input',{type:'number',min:'0',max:'10080',value:String(s.cleanup??60),class:'px-num','aria-label':'Minutes after the update'});const pre=el('input',{type:'checkbox',checked:s.prepatch!==false||null});
 const bstore=el('input',{value:s.backup_storage||'',class:'px-storage',spellcheck:'false',placeholder:'automatic','aria-label':'Backup storage'});
 const smsg=el('p',{class:'px-note',role:'status'});
 dlg.replaceChildren(el('h2',{id:'px-setup-title',text:'Proxmox settings'}),
  el('h3',{text:'Before patching'}),el('div',{class:'px-settings'},el('label',{class:'px-check'},pre,' Take a snapshot before patches install'),el('label',{class:'px-check'},'Keep the newest ',keep,' pre-patch snapshot(s) per VM'),el('label',{class:'px-check'},'Delete it ',cleanup,' minutes after the update (0 = keep)'),
   el('label',{class:'px-check'},'Backup storage ',bstore,el('small',{text:' (empty = the storage that points at your Proxmox Backup Server)'}))),smsg,
  el('p',{class:'px-note',text:`Connected as ${s.token_id}${s.configured_by?' · set up by '+s.configured_by:''}${s.configured_at?' on '+when(s.configured_at):''}. Token, nodes and Proxmox Backup Server: Integrations › Proxmox.`}),
  el('div',{class:'px-dlgactions'},el('a',{class:'button secondary px-btn',href:'#int-proxmox',text:'Open the Proxmox integration',onclick:()=>dlg.close()}),button('Close',()=>dlg.close()),
   button('Save',async()=>{try{await post({action:'settings',prepatch:pre.checked,keep:Number(keep.value),cleanup:Number(cleanup.value),backup_storage:bstore.value.trim()});smsg.className='px-note px-good';smsg.textContent='Saved.';load(true);}catch(e){smsg.className='px-note px-bad';smsg.textContent=e.message;}},'')));
 dlg.showModal();pre.focus();}

// ------------------------------------------------------------------ wiring
function route(){if(HOSTRE.test(location.hash))load();if(/^#agents/.test(location.hash))loadVms();}
window.addEventListener('hashchange',route);
document.addEventListener('click',e=>{if(e.target.closest('#hd-refresh')&&HOSTRE.test(location.hash))setTimeout(()=>load(true),50);});
const rowsObs=new MutationObserver(()=>decorate());
function observe(){const r=$('af-rows');if(r)rowsObs.observe(r,{childList:true});}
setInterval(()=>{if(document.hidden)return;if(HOSTRE.test(location.hash)&&!$('px-setup')?.open)load();},30000);
setInterval(()=>{if(!document.hidden&&/^#agents/.test(location.hash))loadVms();},12000);
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',()=>{observe();route();});else{observe();route();}
})();
