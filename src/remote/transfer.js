'use strict';
// HX WINDOWS AGENT FILES 2.6.0: file transfer and clipboard sync for the agent remote desktop (loaded after desktop.js).
// Agent -> browser: 6 remote clipboard text (UTF-8), 7 file event (JSON), 8 download data ([id u16][seq u32][bytes]);
// broker -> browser: 16 features (JSON). Browser -> broker: JSON {t:'c'|'ls'|'up'|'ux'|'dl'|'dx'|'da'} and binary upload
// chunks [1][id u16][data]. The broker validates every message and enforces the the RMM server policy.
window.hxXfer=(()=>{
 const CHUNK=60000,CLIP_CHUNK=12000,CLIP_MAX=1000000,MAX_FILE=4*1024**3,WINDOW=4*1024*1024,BAD=/[\x00-\x1f<>:"/\\|?*]/g;
 let feats={files:false,clipboard:false},on=false,cwd=null,lastClip=null,pendingRemote=null,pendingDrops=[],nextId=1,pumping=false,dropTimer=0;
 const jobs=new Map(),queue=[],panel=$('xfer'),listEl=$('xf-list'),jobsEl=$('xf-jobs'),dropEl=$('drop'),stage=$('stage');
 const el=(tag,cls,text)=>{const n=document.createElement(tag);if(cls)n.className=cls;if(text!=null)n.textContent=text;return n;};
 const fmt=n=>n<1024?n+' B':n<1048576?(n/1024).toFixed(n<10240?1:0)+' KB':n<1073741824?(n/1048576).toFixed(1)+' MB':(n/1073741824).toFixed(2)+' GB';
 const sleep=ms=>new Promise(r=>setTimeout(r,ms));
 const join=(dir,name)=>dir.endsWith('\\')?dir+name:dir+'\\'+name;
 const live=j=>['queued','opening','open'].includes(j.state);
 function newId(){for(let i=0;i<65535;i++){const v=nextId;nextId=nextId>=65535?1:nextId+1;if(!jobs.has(v))return v;}return 0;}
 function cleanName(n){let s=String(n||'').replace(BAD,'_').replace(/[. ]+$/,'');if(!s||s==='.'||s==='..')s='file';if(s.length>255){const dot=s.lastIndexOf('.'),ext=dot>0&&s.length-dot<=16?s.slice(dot):'';s=s.slice(0,255-ext.length)+ext;}return s;}

 // ---- features, connection state and panel placement
 function apply(){
  const files=on&&feats.files,clip=on&&feats.clipboard;
  $('files').disabled=!files;$('clipsync').disabled=!clip;
  $('files').title=files?'Upload and download files (or drag files onto the screen)':feats.agent?'File transfer needs a newer HyperX agent on this device':on?'File transfer is turned off for this device on the RMM server':'Connect first';
  $('clipsync').parentElement.title=clip?'Copy text between this browser and the remote clipboard automatically':feats.agent?'Clipboard sync needs a newer HyperX agent on this device':on?'Clipboard sync is turned off for this device on the RMM server':'Connect first';
  if(!files)show(false);
 }
 function place(){const nav=$('bar'),top=document.fullscreenElement||!nav?8:Math.max(8,Math.round(nav.getBoundingClientRect().bottom)+6);document.documentElement.style.setProperty('--xf-top',top+'px');}
 function show(v){panel.hidden=!v;$('files').setAttribute('aria-expanded',String(v));if(v){place();if(cwd===null)list('');}}
 function controls(o){
  on=o;
  if(!o){feats={files:false,clipboard:false};cwd=null;pendingDrops=[];queue.length=0;for(const j of jobs.values())if(live(j))finish(j,'error','Session ended');lastClip=null;pendingRemote=null;}
  apply();
 }

 // ---- folder listing
 function list(p){if(!open()||!feats.files)return;listEl.replaceChildren(el('li','note','Loading…'));send({t:'ls',p});}
 function places(d){
  const sel=$('xf-places'),opts=[['','Go to…']].concat((d.places||[]).map(x=>[x.p,x.n]));
  sel.replaceChildren(...opts.map(([v,t])=>{const o=el('option',null,t);o.value=v;return o;}));sel.value='';
 }
 function showList(d){
  places(d);
  if(d.error){listEl.replaceChildren(el('li','note err',d.error+(d.path?' · '+d.path:'')));return;}
  cwd=d.path;$('xf-cwd').textContent=cwd;$('xf-cwd').title=cwd;$('xf-up').disabled=!d.parent;$('xf-up').dataset.p=d.parent||'';
  const rows=(d.entries||[]).map(x=>{
   const li=el('li',x.d?'dir':'file'),n=el('button','n',(x.d?'📁 ':'')+x.n);n.type='button';n.title=x.n;li.append(n);
   if(x.d)n.onclick=()=>list(join(cwd,x.n));
   else{const g=el('button','get','⬇');g.type='button';g.title='Download '+x.n;g.setAttribute('aria-label','Download '+x.n);g.onclick=()=>download(join(cwd,x.n),x.n);li.append(el('span','s',fmt(x.s)),g);}
   return li;});
  if(!rows.length)rows.push(el('li','note','Empty folder · drop files here to upload'));
  if(d.more)rows.push(el('li','note','Showing the first 3,000 items'));
  listEl.replaceChildren(...rows);
  if(pendingDrops.length){const f=pendingDrops;pendingDrops=[];for(const x of f)upload(x,cwd);}
 }

 // ---- transfer list
 function render(j){
  if(!j.li){j.li=el('li');j.t=el('span','t',(j.kind==='up'?'⬆ ':'⬇ ')+j.name);j.btn=el('button',null,'Cancel');j.btn.type='button';j.btn.onclick=()=>cancel(j);j.st=el('span','st');j.bar=el('progress');j.li.append(j.t,j.btn,j.st,j.bar);jobsEl.prepend(j.li);while(jobsEl.children.length>12){const last=jobsEl.lastElementChild;const o=[...jobs.values()].find(x=>x.li===last);if(o&&live(o))break;last.remove();if(o)jobs.delete(o.id);}}
  const done=j.kind==='up'?Math.max(j.acked,0):j.got,total=j.size||0;
  j.bar.max=total||1;j.bar.value=j.state==='done'?(total||1):Math.min(done,total||1);j.bar.hidden=!live(j);j.btn.hidden=!live(j);
  j.st.className='st'+(j.state==='error'?' err':j.state==='done'?' ok':'');
  j.st.textContent=j.state==='queued'?'Waiting…':j.state==='opening'?'Starting…':j.state==='open'?fmt(done)+' of '+(total?fmt(total):'?'):j.state==='done'?(j.kind==='up'?'Saved to '+(j.path||j.dir):'Downloaded · '+fmt(j.got)):j.state==='cancelled'?'Cancelled':'Failed: '+(j.error||'unknown error');
  j.st.title=j.st.textContent;
 }
 function finish(j,state,error){if(!live(j)&&state!=='done')return;j.state=state;if(error)j.error=error;if(j.kind==='dl'&&state!=='done'){j.chunks=[];if(j.writer)j.writer.abort().catch(()=>{});}render(j);}
 function cancel(j){if(!live(j))return;if(j.state!=='queued')send({t:j.kind==='up'?'ux':'dx',id:j.id});finish(j,'cancelled');}

 // ---- uploads: one file at a time, at most 4 MB ahead of what the agent has written
 function upload(file,dir){
  if(!on||!feats.files)return;
  if(viewOnly()){status('View only: uploads are paused');return;}
  const id=newId();if(!id)return;
  const j={id,kind:'up',file,name:cleanName(file.name),dir,size:file.size,sent:0,acked:0,state:'queued'};jobs.set(id,j);
  if(file.size>MAX_FILE){finish(j,'error','Larger than 4 GB');return;}
  render(j);queue.push(j);pump();
 }
 async function until(cond){while(!cond()){if(!on)return false;await sleep(25);}return true;}
 async function pump(){
  if(pumping)return;pumping=true;
  try{while(queue.length){const j=queue.shift();if(j.state==='queued')await run(j);}}finally{pumping=false;}
 }
 async function run(j){
  j.state='opening';render(j);send({t:'up',id:j.id,p:j.dir,n:j.name,z:j.size});
  if(!await until(()=>j.state!=='opening')||j.state!=='open')return;
  for(let o=0;o<j.size&&j.state==='open';o+=CHUNK){
   let buf;try{buf=new Uint8Array(await j.file.slice(o,o+CHUNK).arrayBuffer());}catch{send({t:'ux',id:j.id});finish(j,'error','Could not read the local file');return;}
   if(!await until(()=>j.state!=='open'||(j.sent-j.acked<WINDOW&&ws&&ws.bufferedAmount<1048576))||j.state!=='open'||!open())return;
   const m=new Uint8Array(3+buf.length);m[0]=1;m[1]=j.id>>8;m[2]=j.id&255;m.set(buf,3);ws.send(m);j.sent=o+buf.length;render(j);
  }
  await until(()=>j.state!=='open');
 }

 // ---- downloads: streamed to disk where the browser allows it, else assembled in memory
 async function download(path,name){
  if(!on||!feats.files)return;
  const id=newId();if(!id)return;
  const j={id,kind:'dl',name,path,got:0,size:0,chunks:[],writer:null,chain:Promise.resolve(),state:'opening'};
  if(window.showSaveFilePicker){
   try{const h=await window.showSaveFilePicker({suggestedName:name});j.writer=await h.createWritable();}
   catch(e){if(e&&e.name==='AbortError')return;j.writer=null;}
  }
  if(!on)return;
  jobs.set(id,j);render(j);send({t:'dl',id,p:path});
 }
 function chunk(b){
  if(b.length<7)return;const v=new DataView(b.buffer,b.byteOffset,b.byteLength),id=v.getUint16(1),seq=v.getUint32(3),j=jobs.get(id);
  if(!j||j.kind!=='dl'||j.state!=='open')return;
  const data=b.slice(7);
  j.chain=j.chain.then(async()=>{if(j.state!=='open')return;if(j.writer)await j.writer.write(data);else j.chunks.push(data);j.got+=data.length;render(j);send({t:'da',id,s:seq});})
   .catch(()=>{send({t:'dx',id});finish(j,'error','Could not write the local file');});
 }
 function save(j){
  j.chain=j.chain.then(async()=>{
   if(j.state!=='open')return;
   if(j.writer)await j.writer.close();
   else{const url=URL.createObjectURL(new Blob(j.chunks,{type:'application/octet-stream'})),a=el('a');a.href=url;a.download=j.name;a.hidden=true;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),60000);j.chunks=[];}
   finish(j,'done');
  }).catch(()=>finish(j,'error','Could not save the file'));
 }
 function event(d){
  if(d.op==='ls'){showList(d);return;}
  const j=jobs.get(d.id);if(!j||j.kind!==d.op)return;
  if(d.state==='open'){if(j.state==='opening'){j.state='open';if(j.kind==='dl')j.size=d.size||0;render(j);}}
  else if(d.state==='progress'){j.acked=d.bytes||0;render(j);}
  else if(d.state==='done'){if(j.kind==='up'){j.acked=j.size;j.path=d.path;finish(j,'done');if(j.dir===cwd&&!panel.hidden)list(cwd);}else save(j);}
  else if(d.state==='error')finish(j,'error',d.error);
  else if(d.state==='cancelled')finish(j,'cancelled');
 }

 // ---- clipboard sync (text): remote changes are copied here; local text is sent on focus and before Ctrl+V
 const syncOn=()=>on&&feats.clipboard&&$('clipsync').checked;
 async function copyHere(text){try{await navigator.clipboard.writeText(text);pendingRemote=null;status('Remote clipboard copied here ('+text.length.toLocaleString()+' characters)');}catch{pendingRemote=text;status('Remote clipboard ready: click the remote screen to copy it here');}}
 function remoteClip(text){lastClip=text;if(syncOn())copyHere(text);}
 async function pushLocal(){
  if(!syncOn()||viewOnly()||!navigator.clipboard||!navigator.clipboard.readText)return;
  let text;try{text=await Promise.race([navigator.clipboard.readText(),sleep(1500).then(()=>null)]);}catch{return;}
  if(typeof text!=='string')return;text=text.replace(/\0/g,'');
  if(!text||text===lastClip||!syncOn())return;
  if(text.length>CLIP_MAX){status('Local clipboard is over 1,000,000 characters; not sent');return;}
  lastClip=text;const cps=Array.from(text);
  for(let i=0;i<cps.length;i+=CLIP_CHUNK)send({t:'c',s:cps.slice(i,i+CLIP_CHUNK).join(''),f:(i===0?1:0)|(i+CLIP_CHUNK>=cps.length?2:0)});
 }
 function beforePaste(){return syncOn()&&!viewOnly()?pushLocal().then(()=>sleep(150)):null;}
 async function granted(){try{return (await navigator.permissions.query({name:'clipboard-read'})).state==='granted';}catch{return false;}}
 canvas.addEventListener('focus',async()=>{if(pendingRemote&&syncOn())copyHere(pendingRemote);if(syncOn()&&await granted())pushLocal();});
 canvas.addEventListener('pointerdown',()=>{if(pendingRemote&&syncOn())copyHere(pendingRemote);});
 $('clipsync').addEventListener('change',()=>{if($('clipsync').checked)pushLocal();});

 // ---- drag and drop onto the remote screen, file picker, panel controls
 const hasFiles=e=>!!e.dataTransfer&&[...e.dataTransfer.types].includes('Files');
 function dropShow(v){clearTimeout(dropTimer);if(v){place();$('drop').textContent=viewOnly()?'View only: uploads are paused':'Drop to upload to '+(cwd||'the signed-in user’s Desktop')+' on '+host;dropEl.hidden=false;dropTimer=setTimeout(()=>{dropEl.hidden=true;},180);}else dropEl.hidden=true;}
 stage.addEventListener('dragover',e=>{if(!hasFiles(e))return;e.preventDefault();const ok=on&&feats.files&&!viewOnly();e.dataTransfer.dropEffect=ok?'copy':'none';if(on&&feats.files)dropShow(true);});
 stage.addEventListener('drop',e=>{
  if(!hasFiles(e))return;e.preventDefault();dropShow(false);if(!on||!feats.files||viewOnly())return;
  const items=[...(e.dataTransfer.items||[])],files=[];let folders=0;
  [...e.dataTransfer.files].forEach((f,i)=>{const it=items[i],entry=it&&it.webkitGetAsEntry?it.webkitGetAsEntry():null;if(entry&&entry.isDirectory)folders++;else files.push(f);});
  if(folders)status('Folders are not uploaded; drop the files inside them (or a .zip)');
  if(!files.length)return;show(true);
  if(cwd)for(const f of files)upload(f,cwd);else{pendingDrops.push(...files);list('');}
 });
 // Files dropped outside the screen never navigate this window away from the session.
 for(const t of ['dragover','drop'])window.addEventListener(t,e=>{if(hasFiles(e))e.preventDefault();});
 $('files').onclick=()=>show(panel.hidden);$('xf-close').onclick=()=>show(false);
 $('xf-reload').onclick=()=>list(cwd||'');$('xf-up').onclick=()=>{if($('xf-up').dataset.p)list($('xf-up').dataset.p);};
 $('xf-places').onchange=()=>{const v=$('xf-places').value;if(v)list(v);};
 $('xf-pick').onclick=()=>{if(cwd)$('xf-input').click();};
 $('xf-input').onchange=()=>{const f=[...$('xf-input').files];$('xf-input').value='';if(cwd)for(const x of f)upload(x,cwd);};
 $('xf-host').textContent=host;
 window.addEventListener('resize',()=>{if(!panel.hidden)place();});document.addEventListener('fullscreenchange',place);

 function message(t,b){
  if(t===6)remoteClip(new TextDecoder().decode(b.subarray(1)));
  else if(t===7){try{event(JSON.parse(new TextDecoder().decode(b.subarray(1))));}catch{}}
  else if(t===8)chunk(b);
  else if(t===16){try{feats=JSON.parse(new TextDecoder().decode(b.subarray(1)));}catch{feats={files:false,clipboard:false};}apply();if(panel.hidden===false&&cwd===null)list('');}
 }
 apply();
 return {message,controls,beforePaste};
})();
