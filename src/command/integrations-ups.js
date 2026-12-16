'use strict';
// UPS (Network UPS Tools) 1.0.0: card, wizard and shutdown plan. Uses the helpers of integrations.js ($, el, api, msg,
// guard, table, when, wizard, tag, S, load). All data is rendered as text (CSP: no inline script or style).
const dur=s=>{s=Math.round(Number(s)||0);if(s<60)return s+' s';if(s<3600)return Math.floor(s/60)+' min'+(s%60?' '+s%60+' s':'');return Math.floor(s/3600)+' h '+Math.floor(s%3600/60)+' min';};
const LEVEL_TAG={healthy:'ok',warning:'warn',critical:'bad',unknown:''};
function upsLine(st){if(!st)return '—';const b=[st.label];if(st.charge!=null)b.push('battery '+st.charge+' %');if(st.runtime!=null)b.push('runtime '+dur(st.runtime));if(st.load!=null)b.push('load '+st.load+' %');return b.join(' · ');}
function btn(text,cls,fn){const b=el('button',cls,text);b.type='button';b.addEventListener('click',()=>fn(b));return b;}

// ---------------------------------------------------------------- card
window.hxUpsRender=function(){
 const U=S.ups||{},sys=U.systems||[],live=U.live||{};
 const t=$('ups-tag');t.textContent=sys.length?sys.length+' UPS':'None';t.className='tag'+(sys.length?' ok':'');
 if(sys.some(x=>live[x.name]?.status?.on_battery)){t.textContent='On battery';t.className='tag bad';}
 const box=$('ups-summary');box.replaceChildren();
 if(sys.length){
  if(!U.monitor_fresh)box.append(el('p','small warn-text','The UPS monitor has not reported in the last minute. Check that hxcommand runs: systemctl status hxcommand'));
  box.append(table(['UPS','NUT server','Status','Model',''],sys.map(x=>{const l=live[x.name]||{},st=l.status;
   const s=l.error&&l.failures?el('span','',(l.failures>=3?'Unreachable: ':'Retrying: ')+l.error):st?tag(upsLine(st),LEVEL_TAG[st.level]):el('span','muted','Waiting for the first reading');
   const b=el('span','row');
   b.append(btn('Change','secondary small',()=>openUps(x)),btn('Remove','secondary small',r=>{if(confirm(`Remove ${x.name}? HyperX RMM stops reading it. Nothing changes on the NUT server.`))guard(r,async()=>{await api('ups/remove',{name:x.name});msg(x.name+' removed.');await load();});}));
   return [x.name,`${x.ups}@${x.host}:${x.port}`,s,[x.info?.mfr,x.info?.model].filter(Boolean).join(' ')||'—',b];})));
 }else box.append(el('p','small muted','No UPS yet.'));
 const ps=$('ups-plan-summary');ps.replaceChildren();const p=U.plan;
 if(p){const r=el('div','result'+(p.armed?' up-armed':''));
  r.append(el('h3','','Shutdown plan: '+(p.armed?'ARMED':'not armed (notifies only)')),
   el('p','small',`${p.ups}: starts when ${U.trigger_text}. `+p.steps.map((s,i)=>`${i+1}. ${s.name} (${s.devices.length} device${s.devices.length>1?'s':''})`).join(' → ')),
   el('p','small muted',p.armed?`Armed by ${p.armed_by} on ${when(p.armed_at)}. It runs on its own when its conditions are met.`:'It only sends a notification when its conditions are met. Open the plan to arm it or run it.'));
  ps.append(r);}
 const run=U.run;if(run&&run.state==='running'){const r=el('div','result bad');r.append(el('h3','','Shutdown plan running'),el('p','small',`Started ${when(run.started)} by ${run.by}: ${run.reason}`));ps.append(r);}
 $('ups-open').textContent='Add a UPS';$('ups-plan-open').hidden=!sys.length;$('ups-plan-open').textContent=p?'Shutdown plan':'Create a shutdown plan';
 if(!$('up').hidden)renderPlanState();};

// ---------------------------------------------------------------- wizard
let uwTested=null,uwEditing=null;
const UW=wizard($('uw'),{onStep(n){if(n===2)fillUpsCheck();if(n===4){uwTested=null;$('uw-save').disabled=true;$('uw-result').replaceChildren();}}});
function uwBody(){return {name:$('uw-name').value.trim().toUpperCase(),host:$('uw-host').value.trim(),port:Number($('uw-port').value)||3493,ups:$('uw-ups').value.trim()};}
function fillUpsCheck(){const b=uwBody(),h=b.host||'192.0.2.40';
 $('uw-check').textContent=`timeout 5 bash -c 'exec 3<>/dev/tcp/${h}/${b.port||3493}; printf "LIST UPS\\nLOGOUT\\n" >&3; cat <&3'`;}
$('uw-addr-next').addEventListener('click',e=>{const b=uwBody();
 if(!/^[A-Z0-9][A-Z0-9-]{0,62}$/.test(b.name)){e.stopImmediatePropagation();msg('Give the UPS a short name: letters, digits and dashes, for example UPS01.',true);return;}
 if(!uwEditing&&(S.ups?.systems||[]).some(x=>x.name===b.name)){e.stopImmediatePropagation();msg(b.name+' already exists. Use "Change" on its row, or choose another name.',true);return;}
 if(!b.host||/[\/\s]/.test(b.host)){e.stopImmediatePropagation();msg('Enter only the host name or IP address of the NUT server, for example 192.0.2.40.',true);return;}
 if(b.ups&&!/^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$/.test(b.ups)){e.stopImmediatePropagation();msg('The UPS name is letters, digits, dot, dash or underscore, for example ups.',true);return;}
 msg('');$('uw-name').value=b.name;},true);
function upsHints(t){const h=el('ul','hints');const add=x=>h.append(el('li','',x));
 if(/name not found/.test(t))add('The RMM server cannot resolve this name. Use the IP address, or add the name to your DNS.');
 if(/refused|timed out|no route|closed the connection/.test(t))add('Check the address and port 3493, that the NUT server runs (Linux: systemctl status nut-server), that it listens on the network (LISTEN in upsd.conf) and that a firewall allows the RMM server.');
 if(/refused this computer|ACCESS/.test(t))add('Add the RMM server\'s IP address to the NUT server\'s allowed devices (Synology: Permitted DiskStation devices), then test again.');
 if(/several UPS|no UPS named/.test(t))add('Enter one of the listed names in step 3.');
 if(/driver|fresh data/.test(t))add('The NUT server cannot talk to the UPS. Check the cable between them and the NUT server\'s UPS settings.');
 return h;}
$('uw-test').addEventListener('click',()=>guard($('uw-test'),async()=>{$('uw-result').replaceChildren();$('uw-save').disabled=true;uwTested=null;const b=uwBody();
 try{const d=await api('ups/test',b);const st=d.status,r=el('div','result ok');
  r.append(el('h3','',`${d.ups}@${d.host}:${d.port}: ${st.label}`),el('p','small',upsLine(st)),el('p','small muted',[[st.mfr,st.model].filter(Boolean).join(' '),st.serial&&'serial '+st.serial,st.driver&&'driver '+st.driver,st.flags.length&&'NUT status '+st.flags.join(' ')].filter(Boolean).join(' · ')||'The UPS reports no model.'));
  if(d.available.length>1)r.append(el('p','small','This NUT server also has: '+d.available.filter(x=>x.name!==d.ups).map(x=>x.name+(x.description?' ('+x.description+')':'')).join(', ')+'. Add each one as its own UPS.'));
  if(st.charge==null&&st.runtime==null)r.append(el('p','small warn-text','The UPS reports neither battery charge nor runtime. The shutdown plan can still use "time on battery" and "low battery".'));
  $('uw-ups').value=d.ups;uwTested=Object.assign(b,{ups:d.ups});$('uw-result').append(r);$('uw-save').disabled=false;}
 catch(e){const r=el('div','result bad');r.append(el('h3','','Not connected'),el('p','',e.message),upsHints(e.message));$('uw-result').append(r);}}));
$('uw-save').addEventListener('click',()=>guard($('uw-save'),async()=>{if(!uwTested)return;await api('ups/save',uwTested);$('uw').hidden=true;msg(uwTested.name+' saved. Its status appears within a few seconds; alerts follow your notification settings.');await load();}));
function openUps(x){uwEditing=x||null;$('uw-title').textContent=x?'Change '+x.name:'Add a UPS';$('uw-name').value=x?.name||'';$('uw-name').readOnly=!!x;$('uw-host').value=x?.host||'';$('uw-port').value=x?.port||3493;$('uw-ups').value=x?.ups||'';$('uw-result').replaceChildren();UW.open();}
$('ups-open').addEventListener('click',()=>{if(S)openUps(null);});

// ---------------------------------------------------------------- shutdown plan
function stepBox(s,i){const box=el('div','up-step');
 const name=el('input');name.type='text';name.maxLength=60;name.value=s.name||('Step '+(i+1));name.className='up-name';
 const sel=el('select');sel.multiple=true;sel.className='up-devs';
 for(const d of S.ups.devices||[]){const o=el('option','',`${d.name} (${d.kind==='windows'?'Windows':'Linux'})`);o.value=d.name;o.selected=(s.devices||[]).includes(d.name);sel.append(o);}
 for(const h of s.devices||[])if(!(S.ups.devices||[]).some(d=>d.name===h)){const o=el('option','',h+' (no longer enrolled)');o.value=h;o.selected=true;sel.append(o);}
 const wait=el('input');wait.type='number';wait.min=0;wait.max=1800;wait.value=s.wait??180;wait.className='up-wait';
 const top=el('div','row');top.append(el('b','',(i+1)+'.'),name);
 const mid=el('div','row');const l=el('label','field');l.append('Devices to shut down (Ctrl or ⌘ to choose several)',sel);mid.append(l);
 const bot=el('div','row');const lw=el('label','check-label');lw.append('Then wait up to ',wait,' seconds for them to be off before the next step');bot.append(lw);
 const ctl=el('div','row');
 ctl.append(btn('Up','secondary small',()=>{const all=readSteps();if(i>0){[all[i-1],all[i]]=[all[i],all[i-1]];drawSteps(all);}}),
  btn('Down','secondary small',()=>{const all=readSteps();if(i<all.length-1){[all[i+1],all[i]]=[all[i],all[i+1]];drawSteps(all);}}),
  btn('Remove step','secondary small',()=>{const all=readSteps();all.splice(i,1);drawSteps(all.length?all:[{name:'Step 1',devices:[],wait:0}]);}));
 box.append(top,mid,bot,ctl);return box;}
function drawSteps(steps){$('up-steps').replaceChildren(...steps.map(stepBox));}
function readSteps(){return [...$('up-steps').querySelectorAll('.up-step')].map(b=>({name:b.querySelector('.up-name').value.trim(),devices:[...b.querySelector('.up-devs').selectedOptions].map(o=>o.value),wait:Number(b.querySelector('.up-wait').value)||0}));}
function readPlan(){const n=id=>Number($(id).value);
 return {ups:$('up-ups').value,trigger:{on_battery_seconds:$('up-c-time').checked?n('up-time'):null,charge_below:$('up-c-charge').checked?n('up-charge'):null,
  runtime_below:$('up-c-runtime').checked?n('up-runtime'):null,low_battery:$('up-c-low').checked},steps:readSteps()};}
function openPlan(){const U=S.ups,p=U.plan;
 $('up-ups').replaceChildren(...U.systems.map(x=>{const o=el('option','',x.name);o.value=x.name;o.selected=p?.ups===x.name;return o;}));
 const t=p?.trigger||{on_battery_seconds:null,charge_below:40,runtime_below:600,low_battery:true};
 for(const [c,i,k] of [['up-c-time','up-time','on_battery_seconds'],['up-c-charge','up-charge','charge_below'],['up-c-runtime','up-runtime','runtime_below']]){$(c).checked=t[k]!=null;if(t[k]!=null)$(i).value=t[k];}
 $('up-c-low').checked=!!t.low_battery;
 drawSteps(p?.steps?.length?p.steps:[{name:'Virtual machines',devices:[],wait:180},{name:'Proxmox nodes',devices:[],wait:0}]);
 $('up-delete').hidden=!p;for(const w of document.querySelectorAll('.wizard'))w.hidden=true;$('up').hidden=false;renderPlanState();$('up').scrollIntoView({block:'start',behavior:'smooth'});}
function renderPlanState(){const U=S.ups,p=U.plan,box=$('up-state');box.replaceChildren();
 if(!p){box.append(el('p','small muted','Save the plan to see what it would do, and to arm it.'));return;}
 const r=el('div','result'+(p.armed?' up-armed':''));
 r.append(el('h3','',p.armed?'Armed: runs on its own':'Not armed: notifies only'),el('p','small',`Saved by ${p.updated_by||'?'} on ${when(p.updated)}. Watches ${p.ups}; starts when ${U.trigger_text} (only while on battery).`));
 if(p.armed)r.append(el('p','small',`Armed by ${p.armed_by} on ${when(p.armed_at)}.`));
 r.append(el('h3','','What it would do now'));
 for(const [i,s] of (U.preview||[]).entries()){r.append(el('p','small',`${i+1}. ${s.name}`+(s.wait?`, then wait up to ${dur(s.wait)}`:'')));
  r.append(table(['Device','Type','Now','Command'],s.devices.map(d=>[d.name,d.kind||'—',d.online==null?'?':d.online?'online':'offline',d.command])));}
 const row=el('div','row');
 if(p.armed)row.append(btn('Disarm','secondary',b=>guard(b,async()=>{await api('ups/disarm',{});msg('Shutdown plan disarmed: it now only notifies.');await load();})));
 else row.append(btn('Arm the plan…','',b=>{const v=prompt('Arming lets HyperX RMM shut down every device in this plan on its own, in this order, when the conditions are met. It approves exactly this plan; any change disarms it.\n\nType ARM to arm it:');if(v==null)return;guard(b,async()=>{await api('ups/arm',{digest:p.digest,confirm:v.trim()});msg('Shutdown plan armed.');await load();});}));
 const running=U.run&&U.run.state==='running';
 if(!running)row.append(btn('Run the plan now…','secondary',b=>{const v=prompt('This shuts down every device in the plan NOW, step by step, whatever the UPS reports.\n\nType SHUT DOWN to run it:');if(v==null)return;guard(b,async()=>{await api('ups/run',{digest:p.digest,confirm:v.trim()});msg('Shutdown plan started.');await load();});}));
 else row.append(btn('Cancel the run','',b=>{if(confirm('Stop the plan? Steps not started yet are not run. Devices already shut down stay off.'))guard(b,async()=>{await api('ups/cancel',{});msg('Cancel requested.');await load();});}));
 r.append(row);box.append(r);
 if(U.run){const x=U.run,rr=el('div','result'+(x.state==='running'?' bad':''));
  rr.append(el('h3','',`Last run: ${x.state}`),el('p','small',`Started ${when(x.started)} by ${x.by}: ${x.reason}.`+(x.finished?` Ended ${when(x.finished)}.`:'')+(x.note?' '+x.note:'')));
  for(const s of x.steps)rr.append(el('p','small',`${s.name}: ${s.state}`),table(['Device','State','Detail'],Object.entries(s.devices).map(([h,d])=>[h,d.state,d.message||''])));
  box.append(rr);}
 if((U.events||[]).length){const ev=el('details');ev.append(el('summary','small','Recent UPS events'),table(['When','Event'],U.events.map(e=>[when(e.at),e.text])));box.append(ev);}}
$('up-add').addEventListener('click',()=>{const all=readSteps();if(all.length>=10){msg('A plan has at most 10 steps.',true);return;}all.push({name:'Step '+(all.length+1),devices:[],wait:0});drawSteps(all);});
$('up-save').addEventListener('click',()=>guard($('up-save'),async()=>{const d=await api('ups/plan',{plan:readPlan()});msg(d.disarmed?'Plan saved. It was armed, so it is now DISARMED until an administrator arms it again.':'Plan saved. It is not armed: it only notifies until you arm it.');await load();renderPlanState();}));
$('up-delete').addEventListener('click',()=>{if(confirm('Delete the shutdown plan?'))guard($('up-delete'),async()=>{await api('ups/plan/delete',{});$('up').hidden=true;msg('Shutdown plan deleted.');await load();});});
$('ups-plan-open').addEventListener('click',()=>{if(S?.ups)openPlan();});
setInterval(()=>{if(S&&(S.ups?.systems||[]).length&&!busy&&document.visibilityState==='visible'&&$('uw').hidden)load();},15000);
