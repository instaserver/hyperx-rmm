// HX RMM PUSH 1.0.0: browser push on this device, and the Approvals page (approve or decline after a fresh
// two-factor code). Built for a phone: the installed app opens here from a push notification.
// Update Center keeps the devices (/updates/api/push), Identity confirms the code (/auth/api/stepup) and Command
// lists and applies the approvals (/updates/command/approvals/api/...).
(()=>{'use strict';
const $=id=>document.getElementById(id);
const UC={'X-HX-Update':'1'},AP={'X-HX-Approval':'1'},PUSH='/updates/api/push',APPROVALS='/updates/command/approvals/api/';
function el(tag,attrs,...kids){const e=document.createElement(tag);for(const[k,v]of Object.entries(attrs||{})){if(v===null||v===undefined||v===false)continue;if(k==='text')e.textContent=v;else if(k==='class')e.className=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else e.setAttribute(k,v===true?'':v);}for(const k of kids.flat())if(k!==null&&k!==undefined)e.append(k);return e;}
async function call(method,url,headers,body){
  const r=await fetch(url,{method,headers:body?{...headers,'Content-Type':'application/json'}:headers,cache:'no-store',credentials:'same-origin',body:body?JSON.stringify(body):undefined});
  const t=await r.text();let d={};try{d=JSON.parse(t);}catch(e){d={error:t.trim()};}
  if(!r.ok){const e=Error(d.error||'The server refused the request (HTTP '+r.status+')');e.data=d;e.status=r.status;throw e;}return d;}
const when=t=>t?new Date(t*1000).toLocaleString([],{dateStyle:'medium',timeStyle:'short'}):'never';
const key=s=>{const raw=atob(s.replace(/-/g,'+').replace(/_/g,'/')+'='.repeat((4-s.length%4)%4));return Uint8Array.from(raw,c=>c.charCodeAt(0));};
const standalone=()=>matchMedia('(display-mode: standalone)').matches||navigator.standalone===true;
const ios=()=>/iPhone|iPad|iPod/.test(navigator.userAgent)||(navigator.platform==='MacIntel'&&navigator.maxTouchPoints>1);

// ---------------------------------------------------------------------------------------------- this device
const supported=()=>window.isSecureContext&&'serviceWorker'in navigator&&'PushManager'in window&&'Notification'in window;
async function registration(){return (await navigator.serviceWorker.getRegistration('/'))||navigator.serviceWorker.register('/sw.js');}
async function current(){if(!supported())return null;try{return await (await registration()).pushManager.getSubscription();}catch(e){return null;}}
async function turnOn(info){
  if(Notification.permission==='denied')throw Error('Notifications are blocked for this site. Allow them in the browser or phone settings, then try again.');
  if(await Notification.requestPermission()!=='granted')throw Error('Notifications were not allowed.');
  const reg=await registration();await navigator.serviceWorker.ready;
  let sub=await reg.pushManager.getSubscription();
  // A subscription made with another server key (keys were rotated) cannot be used: start again.
  if(sub&&sub.options&&sub.options.applicationServerKey){const a=new Uint8Array(sub.options.applicationServerKey),b=key(info.public_key);if(a.length!==b.length||a.some((x,i)=>x!==b[i])){await sub.unsubscribe();sub=null;}}
  if(!sub)sub=await reg.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:key(info.public_key)});
  await call('POST',PUSH+'/subscribe',UC,{subscription:sub.toJSON()});}
async function turnOff(){const sub=await current();if(!sub)return;await call('POST',PUSH+'/unsubscribe',UC,{endpoint:sub.endpoint}).catch(()=>{});await sub.unsubscribe();}

function devicePanel(where,compact){
  const box=el('div',{class:'panel hx-content-panel hx-push',id:compact?'hx-push-ap':'hx-push'}),msg=el('p',{class:'hx-push-msg',role:'status'});
  const say=(t,s)=>{msg.textContent=t||'';msg.dataset.state=s||'';};
  async function draw(){
    let info,sub;
    try{[info,sub]=await Promise.all([call('GET',PUSH,UC),current()]);}catch(e){box.replaceChildren(el('h2',{text:'Push on this device'}),msg);say(e.message,'warn');return;}
    // The server names a device by the first 16 hex digits of the SHA-256 of its push address.
    const id=sub?[...new Uint8Array(await crypto.subtle.digest('SHA-256',new TextEncoder().encode(sub.endpoint)))].map(x=>x.toString(16).padStart(2,'0')).join('').slice(0,16):null;
    const on=!!id&&info.devices.some(d=>d.id===id&&d.user===info.user),kids=[el('h2',{text:'Push on this device'})];
    if(!info.available)kids.push(el('p',{class:'hx-push-help',text:info.problem}));
    else if(!supported())kids.push(el('p',{class:'hx-push-help',text:ios()&&!standalone()?'On iPhone and iPad, push works in the installed app: tap Share, then Add to Home Screen, open HyperX RMM from the Home Screen and turn push on there (iOS 16.4 or later).':'This browser cannot receive push notifications here. Use a current Chrome, Edge, Firefox or Safari over HTTPS.'}));
    else{
      kids.push(el('p',{class:'hx-push-help',text:compact?'Get a notification on this device when something waits for your approval.':'Alerts and approval requests arrive on this device even when HyperX RMM is closed. The message is encrypted for this device; the browser\'s push service only carries it.'}));
      const act=el('div',{class:'hx-actions'});
      if(on){act.append(el('button',{type:'button',class:'button secondary',text:'Send a test',onclick:async e=>{e.target.disabled=true;say('Sending…');try{const d=await call('POST',PUSH+'/test',UC,{});say(d.ok?'Sent to '+d.sent+' of your devices. It should arrive in a few seconds.':'Not sent: '+d.error,d.ok?'good':'warn');}catch(x){say(x.message,'warn');}finally{e.target.disabled=false;}}}),
        el('button',{type:'button',class:'button secondary',text:'Turn off on this device',onclick:async()=>{say('Turning off…');try{await turnOff();await draw();say('Push is off on this device.','good');}catch(x){say(x.message,'warn');}}}));}
      else act.append(el('button',{type:'button',class:'button',text:'Turn on push on this device',onclick:async e=>{e.target.disabled=true;say('Asking the browser…');try{await turnOn(info);await draw();say('Push is on. Send a test to check it arrives.','good');}catch(x){say(x.message,'warn');e.target.disabled=false;}}}));
      kids.push(el('p',{class:'hx-push-state',text:on?'On for this device.':'Off for this device.'}),act);
      if(!compact&&info.admin&&!info.channel_on)kids.push(el('p',{class:'hx-push-help',text:'Alerts also need the Browser push channel switched on below. Approval requests are sent either way.'}));}
    if(!compact&&info.devices.length){
      kids.push(el('h3',{text:info.admin?'Devices with push on':'Your devices'}),el('div',{class:'tablewrap'},el('table',{},
        el('thead',{},el('tr',{},['Device',...(info.admin?['Account']:[]),'Turned on','Last delivered',''].map(t=>el('th',{text:t})))),
        el('tbody',{},info.devices.map(d=>el('tr',{},el('td',{text:d.label||'Browser'}),...(info.admin?[el('td',{text:d.user||''})]:[]),el('td',{text:when(d.created)}),
          el('td',{text:d.last_error?'Failed: '+d.last_error:when(d.last_ok)}),
          el('td',{},el('button',{type:'button',class:'button secondary',text:'Remove',onclick:async()=>{try{await call('POST',PUSH+'/unsubscribe',UC,{device:d.id});await draw();say('Removed.','good');}catch(x){say(x.message,'warn');}}}))))))));}
    kids.push(msg);box.replaceChildren(...kids);}
  where(box);return draw;}

let notifyDraw=null;
function notificationsPage(){
  if(location.hash!=='#notifications'){const b=$('hx-push');if(b)b.hidden=true;return;}
  if(!notifyDraw){const head=document.querySelector('#events .pagehead');if(!head)return;notifyDraw=devicePanel(b=>head.after(b),false);}
  $('hx-push').hidden=false;notifyDraw();}

// ---------------------------------------------------------------------------------------------- approvals
const page=$('approvals');let stepupUntil=0,timer=null,apDraw=null,busy=false;
function badge(n){const b=$('hx-ap-badge');if(b){b.textContent=n>99?'99+':String(n);b.hidden=!n;}const c=$('hx-ap-count');if(c)c.textContent=n?n+' WAITING':'NOTHING WAITING';}
async function stepup(code){const d=await call('POST','/auth/api/stepup',{},{code});stepupUntil=(d.until||0)*1000;}
function item(it,canDecide){
  const res=el('p',{class:'hx-ap-result',role:'status'}),codeRow=el('div',{class:'hx-ap-code',hidden:true});
  const say=(t,s)=>{res.textContent=t||'';res.dataset.state=s||'';};
  const pick=canDecide?el('input',{type:'checkbox',class:'hx-ap-pick','aria-label':'Select '+it.title,'data-source':it.source,'data-id':it.id,onchange:()=>bulkSync()}):null;
  const card=el('article',{class:'hx-ap-item','data-source':it.source},
    el('div',{class:'hx-ap-head'},pick,el('span',{class:'hx-ap-source',text:it.source_label}),el('span',{class:'hx-ap-when',text:when(it.at)})),
    el('h3',{text:it.title}),el('p',{class:'hx-ap-detail',text:it.detail||''}),
    it.requested_by?el('p',{class:'hx-ap-by',text:'Requested by '+it.requested_by}):null);
  if(!canDecide){card.append(el('p',{class:'hx-ap-by',text:'Only administrators approve requests.'}));return card;}
  let pending=null;const buttons=el('div',{class:'hx-actions'});
  async function apply(decision){
    if(busy)return;busy=true;for(const b of card.querySelectorAll('button'))b.disabled=true;say(decision==='approve'?'Approving…':'Declining…');
    try{const d=await call('POST',APPROVALS+'decide',AP,{source:it.source,id:it.id,decision});say(d.result||'Done.','good');card.dataset.done='1';setTimeout(load,1500);}
    catch(e){if(e.data&&e.data.need==='stepup'){stepupUntil=0;ask(decision);say('');}else say(e.message,'warn');for(const b of card.querySelectorAll('button'))b.disabled=false;}
    finally{busy=false;}}
  function ask(decision){
    pending=decision;const input=el('input',{type:'text',inputmode:'numeric',autocomplete:'one-time-code',pattern:'[0-9 ]*',maxlength:'7',placeholder:'123456','aria-label':'Code from your authenticator app'});
    const go=el('button',{type:'submit',class:'button',text:decision==='approve'?'Confirm and approve':'Confirm and decline'});
    const form=el('form',{class:'hx-ap-form'},input,go);
    form.addEventListener('submit',async e=>{e.preventDefault();go.disabled=true;say('Checking the code…');
      try{await stepup(input.value);codeRow.hidden=true;await apply(pending);}
      catch(x){if(x.data&&x.data.need==='signin'){codeRow.replaceChildren(el('p',{text:x.message}),el('a',{class:'button',href:'/auth/',text:'Sign in again'}));}else{say(x.message,'warn');input.select();}}
      finally{go.disabled=false;}});
    codeRow.replaceChildren(el('label',{text:'Enter the newest 6-digit code from your authenticator app. It confirms it is you for the next 5 minutes.'}),form,
      el('button',{type:'button',class:'button secondary',text:'Cancel',onclick:()=>{codeRow.hidden=true;say('');}}));
    codeRow.hidden=false;input.focus();}
  const tap=decision=>()=>Date.now()<stepupUntil-5000?apply(decision):ask(decision);
  buttons.append(el('button',{type:'button',class:'button',text:'Approve',onclick:tap('approve')}),el('button',{type:'button',class:'button secondary hx-ap-decline',text:'Decline',onclick:tap('decline')}));
  card.append(buttons,codeRow,res);return card;}
// HX APPROVALS 1.1: approve or decline several requests at once, after one code. Each one is still checked and
// decided on its own by the server, and the result of each is shown.
let bulkBar=null;
function picked(){return [...page.querySelectorAll('.hx-ap-pick:checked')].map(b=>({source:b.dataset.source,id:b.dataset.id}));}
function bulkSync(){if(!bulkBar)return;const n=picked().length,all=page.querySelectorAll('.hx-ap-pick').length;bulkBar.count.textContent=n?n+' selected':'None selected';
  for(const b of bulkBar.buttons)b.disabled=!n||busy;bulkBar.all.checked=all>0&&n===all;bulkBar.all.indeterminate=n>0&&n<all;}
function bulk(){
  const res=el('p',{class:'hx-ap-result',role:'status'}),codeRow=el('div',{class:'hx-ap-code',hidden:true}),count=el('span',{class:'hx-ap-by'});
  const say=(t,s)=>{res.textContent=t||'';res.dataset.state=s||'';};
  const all=el('input',{type:'checkbox','aria-label':'Select every request',onchange:e=>{for(const b of page.querySelectorAll('.hx-ap-pick'))b.checked=e.target.checked;bulkSync();}});
  async function apply(decision){
    const items=picked();if(busy||!items.length)return;busy=true;bulkSync();say((decision==='approve'?'Approving ':'Declining ')+items.length+'…');
    try{const d=await call('POST',APPROVALS+'decide_many',AP,{items,decision});const bad=d.results.filter(r=>r.error);
      say(`${d.results.length-bad.length} of ${d.results.length} ${decision==='approve'?'approved':'declined'}.`+(bad.length?' Not decided: '+bad.map(r=>(r.title||r.id)+' ('+r.error+')').join('; '):''),bad.length?'warn':'good');for(const b of page.querySelectorAll('.hx-ap-pick'))b.checked=false;setTimeout(load,2500);}
    catch(e){if(e.data&&e.data.need==='stepup'){stepupUntil=0;ask(decision);say('');}else say(e.message,'warn');}
    finally{busy=false;bulkSync();}}
  function ask(decision){
    const input=el('input',{type:'text',inputmode:'numeric',autocomplete:'one-time-code',pattern:'[0-9 ]*',maxlength:'7',placeholder:'123456','aria-label':'Code from your authenticator app'});
    const go=el('button',{type:'submit',class:'button',text:decision==='approve'?'Confirm and approve selected':'Confirm and decline selected'});
    const form=el('form',{class:'hx-ap-form'},input,go);
    form.addEventListener('submit',async e=>{e.preventDefault();go.disabled=true;say('Checking the code…');
      try{await stepup(input.value);codeRow.hidden=true;await apply(decision);}
      catch(x){say(x.message,'warn');input.select();}finally{go.disabled=false;}});
    codeRow.replaceChildren(el('label',{text:'Enter the newest 6-digit code from your authenticator app. It confirms it is you for the next 5 minutes.'}),form,
      el('button',{type:'button',class:'button secondary',text:'Cancel',onclick:()=>{codeRow.hidden=true;say('');}}));
    codeRow.hidden=false;input.focus();}
  const tap=decision=>()=>Date.now()<stepupUntil-5000?apply(decision):ask(decision);
  const buttons=[el('button',{type:'button',class:'button',text:'Approve selected',onclick:tap('approve')}),el('button',{type:'button',class:'button secondary hx-ap-decline',text:'Decline selected',onclick:tap('decline')})];
  const box=el('div',{class:'hx-ap-bulk'},el('div',{class:'hx-actions'},el('label',{class:'hx-ap-by'},all,' All'),count,...buttons),codeRow,res);
  bulkBar={box,buttons,count,all};return box;}
async function load(){
  if(!page)return;
  try{
    const d=await call('GET',APPROVALS+'pending',AP);badge(d.items.length);
    if(location.hash!=='#approvals')return;
    if(page.querySelector('.hx-ap-code:not([hidden])')||page.querySelector('.hx-ap-pick:checked'))return; // someone is typing a code or choosing: do not redraw under them
    stepupUntil=Math.max(stepupUntil,(d.stepup_until||0)*1000);
    const list=$('hx-ap');
    bulkBar=null;
    list.replaceChildren(...d.problems.map(p=>el('p',{class:'hx-push-msg','data-state':'warn',text:p})),...(d.can_decide&&d.items.length>1?[bulk()]:[]),
      ...(d.items.length?d.items.map(i=>item(i,d.can_decide)):[el('div',{class:'hx-ap-empty'},el('h3',{text:'Nothing waits for approval'}),el('p',{text:'New requests appear here, and on every device with push turned on.'}))]));
    bulkSync();
  }catch(e){if(location.hash==='#approvals')$('hx-ap').replaceChildren(el('p',{class:'hx-push-msg','data-state':'warn',text:e.message}));}}
function approvalsPage(){
  if(!page)return;
  if(location.hash!=='#approvals')return;
  if(!apDraw)apDraw=devicePanel(b=>page.append(b),true);
  apDraw();load();}

function seen(){notificationsPage();approvalsPage();}
window.addEventListener('hashchange',seen);
document.addEventListener('visibilitychange',()=>{if(!document.hidden)load();});
seen();load();timer=setInterval(load,60000);
})();
