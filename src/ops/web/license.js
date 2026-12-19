// HX RMM LICENSE 1.0: Administration › License, and the license banners above every page. Update Center (root) keeps the
// license (/updates/api/license); the license key itself never comes back to the browser, only its last group.
(()=>{'use strict';
const get=id=>document.getElementById(id);
const H={'X-HX-Update':'1'},API='/updates/api/license';
let data=null,busy=false,loaded=0;
function el(tag,props,...kids){const e=document.createElement(tag);for(const[k,v]of Object.entries(props||{})){if(k==='text')e.textContent=v;else if(k==='class')e.className=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else if(v!==undefined&&v!==null&&v!==false)e.setAttribute(k,v===true?'':v);}for(const k of kids)if(k!=null)e.append(k);return e;}
const when=t=>t?new Date(t*1000).toLocaleString([],{dateStyle:'medium',timeStyle:'short'}):'-';
const day=t=>t?new Date(t*1000).toLocaleDateString([],{dateStyle:'medium'}):'-';
const iso=s=>s?Date.parse(s)/1000:null;
const ago=t=>{if(!t)return 'never';const h=(Date.now()/1000-t)/3600;return h<1?`${Math.max(1,Math.round(h*60))} min ago`:h<48?`${Math.round(h)} h ago`:`${Math.round(h/24)} days ago`;};
const PLAN={free:'Free',trial:'Trial',paid:'Paid'};
const MODE={active:'Active',unlicensed:'Free tier',grace:'Ended, in grace period',lapsed:'Ended, free tier applies'};
async function call(body){
  const r=await fetch(API,{method:body?'POST':'GET',headers:body?{...H,'Content-Type':'application/json'}:H,cache:'no-store',credentials:'same-origin',body:body?JSON.stringify(body):undefined});
  const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Request failed ('+r.status+')');return d;}

// ---- banners above every page -----------------------------------------------------------------------------------
function banners(d){
  const main=get('main');if(!main)return;
  let box=get('hx-lic-banners');
  if(!box){box=el('div',{id:'hx-lic-banners',class:'hx-lic-banners',role:'status'});main.prepend(box);}
  const list=(d&&d.banners)||[];
  box.replaceChildren(...list.map(b=>el('div',{class:'hx-lic-banner','data-level':b.level},el('span',{text:b.text}),location.hash==='#license'?null:el('a',{href:'#license',text:'License'}))));
  box.hidden=!list.length;
}

// ---- the License page --------------------------------------------------------------------------------------------
function kpi(label,value,detail,level){return el('div',{class:'card kpi','data-level':level||undefined},el('div',{class:'label',text:label}),el('div',{class:'value',text:value}),el('div',{class:'detail',text:detail||''}));}
function say(text,bad){const s=get('lic-status');if(!s)return;s.textContent=text||'';s.dataset.state=text?(bad?'warn':'good'):'';s.hidden=!text;}
async function act(body,button){
  if(busy)return;busy=true;if(button)button.disabled=true;say('Working…');
  try{const d=await call(body);data=d;render(d);say(d.note||'Done.');}
  catch(e){say(e.message,true);}
  finally{busy=false;if(button)button.disabled=false;}}
function field(label,input,help){return el('label',{class:'hx-lic-field'},el('strong',{text:label}),input,help?el('small',{text:help}):null);}
function render(d){
  const root=get('lic-root');if(!root)return;
  banners(d);
  const L=d.lease||{},exp=iso(L.license_expires),lease=iso(L.lease_expires);
  get('lic-live').textContent=(PLAN[d.plan]||d.plan||'').toUpperCase()+' · '+(MODE[d.mode]||d.mode||'').toUpperCase();
  const used=d.devices==null?'-':`${d.devices} of ${d.enroll_limit}`;
  const devLevel=d.devices==null?'unknown':d.over?(d.enroll_open?'warning':'critical'):d.devices>=0.9*d.enroll_limit?'warning':'healthy';
  const kpis=el('div',{class:'grid four'},
    kpi('Plan',(PLAN[d.plan]||d.plan)+(L.customer?' · '+L.customer:''),MODE[d.mode]||'',d.mode==='grace'?'critical':d.mode==='lapsed'?'warning':'healthy'),
    kpi('Devices in use',used,d.enroll_open?'New devices can enroll':'New devices cannot enroll',devLevel),
    kpi(d.mode==='grace'?'Free tier from':'License ends',d.mode==='grace'?day(d.grace_ends):exp?day(exp):'No end date',L.kind==='offline'?'Offline license file':lease?`Lease valid until ${when(lease)}`:'Not registered yet',d.mode==='grace'?'critical':exp&&exp-Date.now()/1000<7*86400?'warning':undefined),
    kpi('Last check-in',ago(d.checkin.last_ok),d.checkin.error?d.checkin.error:`with ${d.server||'the license server'}`,d.checkin.error?'warning':undefined));
  const rows=[['License key',d.license_key||'None yet (free tier)'],['License id',L.license_id||'-'],['Instance id',d.instance_id||'-'],
    ['Updates',d.updates?'Included':'Not included while the license is not active'],['HX RMM version',d.version||'-'],
    ['Over the limit since',d.over_since?day(d.over_since)+(d.over_grace_ends?' (enrollment stops '+day(d.over_grace_ends)+')':''):null]].filter(r=>r[1]!=null);
  const facts=el('div',{class:'panel hx-content-panel'},el('h2',{text:'This server'}),el('dl',{class:'hx-lic-facts'},...rows.flatMap(([k,v])=>[el('dt',{text:k}),el('dd',{text:v})])),
    el('p',{class:'muted',text:'A device is an agent that checked in during the last 30 days. Proxmox and VMware hosts, network devices and uptime probes are free. Over the limit, new devices can still enroll for 14 days. When a license ends, existing devices keep working; new enrollments above the free tier and updates stop, and after 45 days the free tier (50 devices) applies.'}));
  const parts=[kpis,facts];
  if(d.can_admin){
    const key=el('input',{type:'text',id:'lic-key',autocomplete:'off',spellcheck:'false',placeholder:'HX-XXXXX-XXXXX-XXXXX-XXXXX-XXXXX'});
    const keyBtn=el('button',{type:'button',class:'button',text:'Use this key'});
    keyBtn.addEventListener('click',()=>act({action:'activate',key:key.value},keyBtn));
    const email=el('input',{type:'email',id:'lic-email',autocomplete:'email',placeholder:'Optional: you@example.com'});
    const trialBtn=el('button',{type:'button',class:'button secondary',text:'Start 30-day trial'});
    trialBtn.addEventListener('click',()=>act({action:'trial',email:email.value},trialBtn));
    const file=el('input',{type:'file',id:'lic-file',accept:'.hxlicense,.txt'});
    const fileBtn=el('button',{type:'button',class:'button secondary',text:'Load license file'});
    fileBtn.addEventListener('click',async()=>{const f=file.files[0];if(!f){say('Choose the .hxlicense file first.',true);return;}if(f.size>16384){say('That file is too large to be an HX RMM license.',true);return;}act({action:'offline',file:await f.text()},fileBtn);});
    const manage=el('div',{class:'panel hx-content-panel'},el('h2',{text:'Change the license'}),
      field('License key',key,'From your purchase e-mail or your HX RMM account.'),el('div',{class:'hx-actions'},keyBtn),
      (d.plan==='free'||d.mode!=='active')?el('div',{},field('Start the 30-day trial',email,'Up to 100 devices, no card needed. A new server starts it on its own; the e-mail address is optional, and the key is sent there.'),el('div',{class:'hx-actions'},trialBtn)):null,
      field('Server without internet',file,`Download an offline license file for instance ${d.instance_id||''} from your HX RMM account.`),el('div',{class:'hx-actions'},fileBtn));
    if(d.license_key&&d.plan!=='free'){
      const off=el('button',{type:'button',class:'button secondary',text:'Release the key from this server'});
      off.addEventListener('click',()=>{if(confirm('Release the license key from this server? It goes back to the free tier (50 devices), and the key can be used on another server.'))act({action:'deactivate'},off);});
      manage.append(el('p',{class:'muted',text:'Moving HX RMM to another server: release the key here, then enter it there.'}),el('div',{class:'hx-actions'},off));
    }
    parts.push(manage);
  }
  if(d.can_edit){
    const refresh=el('button',{type:'button',class:'button secondary',text:'Check in now'});
    refresh.addEventListener('click',()=>act({action:'refresh'},refresh));
    parts[1].append(el('div',{class:'hx-actions'},refresh));
    const prog=el('input',{type:'checkbox',id:'lic-program'});prog.checked=!!d.improvement_program;
    prog.addEventListener('change',()=>act({action:'program',on:prog.checked},prog));
    const program=el('div',{class:'panel hx-content-panel'},el('h2',{text:'Customer improvement program'}),
      el('label',{class:'hx-setting'},el('span',{},el('strong',{text:'Send anonymous server health with the daily check-in'}),
        el('small',{text:'HX RMM version, device counts by operating system, the OS and Python version, uptime, disk use, failed HX RMM services and whether the nightly backup works. Never names, addresses, devices or customer data. You can leave at any time.'})),prog));
    const cat=el('select',{id:'lic-fb-cat'},...[['idea','An idea'],['problem','A problem'],['other','Something else']].map(([v,t])=>el('option',{value:v,text:t})));
    const msg=el('textarea',{id:'lic-fb-msg',rows:'5',maxlength:'5000',placeholder:'What would make HX RMM better for you?'});
    const mail=el('input',{type:'email',id:'lic-fb-email',autocomplete:'email',placeholder:'Optional, if you would like an answer'});
    const send=el('button',{type:'button',class:'button',text:'Send feedback'});
    send.addEventListener('click',async()=>{await act({action:'feedback',category:cat.value,message:msg.value,email:mail.value||null},send);if(get('lic-status').dataset.state==='good')msg.value='';});
    const fb=el('div',{class:'panel hx-content-panel'},el('h2',{text:'Send feedback'}),el('p',{class:'muted',text:'Goes straight to the HX RMM team with this server\'s license id. Nothing else is attached.'}),
      field('About',cat),field('Message',msg),field('Your e-mail',mail),el('div',{class:'hx-actions'},send));
    parts.push(program,fb);
  }else{
    parts.push(el('p',{class:'muted',text:'Read-only: an administrator changes the license.'}));
  }
  root.replaceChildren(...parts);
}
async function load(force){
  if(busy&&!force)return;
  try{const d=await call();data=d;loaded=Date.now();if(location.hash==='#license')render(d);else banners(d);}
  catch(e){if(location.hash==='#license'){get('lic-live').textContent='UNAVAILABLE';say(e.message,true);}}
}
function onRoute(){if(location.hash==='#license'){if(data)render(data);load(true);}else if(data)banners(data);}
function init(){load(true);window.addEventListener('hashchange',onRoute);setInterval(()=>{if(!document.hidden&&Date.now()-loaded>5*60000)load(false);},60000);}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
})();
