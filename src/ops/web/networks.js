// Settings → Networks: the administrator and agent networks. Update Center (root) makes the change.
(()=>{'use strict';
const get=id=>document.getElementById(id);
const box=get('hx-networks');if(!box)return;
const admin=get('hx-net-admin'),agents=get('hx-net-agents'),save=get('hx-net-save'),status=get('hx-net-status'),you=get('hx-net-client');
const H={'X-HX-Update':'1'};let timer=null,loaded=false;
const list=t=>t.split(/[\s,]+/).filter(Boolean);
function show(text,state){status.textContent=text;status.dataset.state=state||'';}
function job(j){
  if(!j)return false;
  const steps=(j.steps||[]).join(' · ');
  if(j.state==='queued'||j.state==='running'){show('Changing the networks… '+steps,'unknown');save.disabled=true;return true;}
  if(j.state==='failed')show('The last change failed: '+(j.error||'unknown error')+' The old networks are still in use.','warn');
  else if(j.state==='done'&&Date.now()/1000-(j.finished||0)<600)show('Saved. HyperX RMM now uses these networks.','good');
  save.disabled=false;return false;}
async function load(){
  try{const r=await fetch('/updates/api/networks',{headers:H,cache:'no-store',credentials:'same-origin'});
    const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Could not read the networks');
    if(!loaded||!(document.activeElement===admin||document.activeElement===agents)){admin.value=d.current.admin.join('\n');agents.value=d.current.agents.join('\n');}
    loaded=true;you.textContent=d.client?`Your computer is ${d.client}.`:'';
    if(job(d.job)){clearTimeout(timer);timer=setTimeout(load,2500);}
  }catch(e){
    // Update Center restarts during a change; keep asking for a little while.
    if(save.disabled){clearTimeout(timer);timer=setTimeout(load,3000);return;}
    show(e.message,'warn');}}
save.addEventListener('click',async()=>{
  save.disabled=true;show('Starting the change…','unknown');
  try{const r=await fetch('/updates/api/networks',{method:'POST',headers:{...H,'Content-Type':'application/json'},cache:'no-store',credentials:'same-origin',body:JSON.stringify({admin:list(admin.value),agents:list(agents.value)})});
    const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'The change was refused');
    job(d.job);clearTimeout(timer);timer=setTimeout(load,2500);
  }catch(e){save.disabled=false;show(e.message,'warn');}});
const seen=()=>{if(location.hash==='#settings')load();};
window.addEventListener('hashchange',seen);seen();
})();
