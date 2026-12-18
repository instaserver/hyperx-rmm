// Monitoring → Uptime probes, and Settings → Metric history. Sentinel runs the probes and reports them in
// /api/sentinel; Update Center (root) saves the probe list and the retention settings. Read-only users see both.
(()=>{'use strict';
const $=id=>document.getElementById(id),H={'X-HX-Update':'1'};
const n=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=String(text);return e;};
const add=(p,...c)=>{p.append(...c);return p;};
const LEVELS=['healthy','warning','critical','unknown','disabled'];
const pill=(level,text)=>n('span','pr-pill pr-'+(LEVELS.includes(level)?level:'unknown'),text);
const when=t=>!Number.isFinite(t)?'—':Date.now()/1000-t<86400?new Date(t*1000).toLocaleTimeString():new Date(t*1000).toLocaleString();
const pct=v=>Number.isFinite(v)?(v>=99.995?'100':v.toFixed(v>=99?2:1))+'%':'—';
const ms=v=>Number.isFinite(v)?(v<10?v.toFixed(1):Math.round(v))+' ms':'—';
const KIND={http:'Website (HTTP/HTTPS)',tcp:'TCP port',ping:'Ping',cert:'Certificate',dns:'DNS name'};
const EVERY={1:'1 minute',5:'5 minutes',15:'15 minutes',60:'1 hour',360:'6 hours',1440:'1 day'};
async function call(url,body){const r=await fetch(url,body===undefined?{headers:H,cache:'no-store',credentials:'same-origin'}:{method:'POST',headers:{...H,'Content-Type':'application/json'},cache:'no-store',credentials:'same-origin',body:JSON.stringify(body)});const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Request failed ('+r.status+')');return d;}

/* ---- Uptime probes page ---- */
const sentinel=$('sentinel');
if(sentinel){
  const link=document.querySelector('.tabs a[data-tab="sentinel"]');
  if(link){const a=n('a');a.href='#probes';a.dataset.tab='probes';a.append(n('span','','Uptime probes'));link.after(a);}
  const sec=n('section','page hx-enterprise-page');sec.id='probes';sec.hidden=true;sentinel.after(sec);
  const head=add(n('div','pagehead'),add(n('div'),n('div','eyebrow','MONITORING / UPTIME PROBES'),n('h1','','Uptime probes'),n('p','','Websites, ports, ping and certificates checked from this server. A failure confirmed by two checks in a row opens a Sentinel incident and is sent to your notification channels.')));
  const addBtn=n('button','button','Add probe');addBtn.type='button';addBtn.hidden=true;head.append(add(n('div','hx-actions'),addBtn));
  const kpis=n('div','grid kpis pr-kpis'),msg=n('p','pr-msg'),form=n('div','panel pr-form'),list=n('div','panel pr-list');msg.setAttribute('role','status');form.hidden=true;
  add(sec,head,kpis,msg,form,list);
  let cfg=null,live=null,editing=null,timer=null;
  const f={};
  const field=(key,label,input,help)=>{const l=add(n('label','pr-field'),n('span','',label));input.id='pr-'+key;l.htmlFor=input.id;l.append(input);if(help)l.append(n('small','',help));f[key]=input;f[key+'_box']=l;return l;};
  const inp=(type,attrs={})=>{const i=n('input');i.type=type;for(const [k,v] of Object.entries(attrs))i.setAttribute(k,v);return i;};
  const sel=opts=>{const s=n('select');for(const [v,t] of opts){const o=n('option','',t);o.value=v;s.append(o);}return s;};
  const title=n('h2','','Add probe'),testOut=n('p','pr-test');testOut.setAttribute('role','status');
  const save=n('button','button','Save probe'),test=n('button','button secondary','Test now'),cancel=n('button','button secondary','Cancel');for(const b of [save,test,cancel])b.type='button';
  add(form,title,add(n('div','pr-fields'),
    field('name','Name',inp('text',{maxlength:80,autocomplete:'off',placeholder:'Intranet'})),
    field('kind','Type',sel(Object.entries(KIND))),
    field('target','URL',inp('text',{maxlength:2000,autocomplete:'off',spellcheck:'false'})),
    field('port','Port',inp('number',{min:1,max:65535})),
    field('expect','Accepted status codes',inp('text',{maxlength:100,placeholder:'200-399'}),'Redirects are not followed.'),
    field('keyword','Text that must appear',inp('text',{maxlength:200,placeholder:'Optional'})),
    field('answer','Must resolve to',inp('text',{maxlength:400,placeholder:'Optional: 192.0.2.10, 192.0.2.11'}),'Every address listed must be in the answer.'),
    field('slow_ms','Slow answer after (ms)',inp('number',{min:1,max:60000,placeholder:'Optional'}),'A slower answer is a warning.'),
    field('interval','Check every',sel(Object.entries(EVERY))),
    field('timeout','Timeout (seconds)',inp('number',{min:1,max:15})),
    field('severity','A failure raises',sel([['critical','Critical'],['warning','Warning']])),
    field('cert_warning_days','Certificate warning (days left)',inp('number',{min:0,max:365})),
    field('cert_critical_days','Certificate critical (days left)',inp('number',{min:0,max:365})),
    field('verify_tls','Require a trusted certificate',inp('checkbox'),'Off for self-signed certificates: only the expiry is checked.'),
    field('enabled','Enabled',inp('checkbox'))),
    add(n('div','hx-actions'),save,test,cancel),testOut);
  function shape(){const k=f.kind.value,https=k==='http'&&/^https:/i.test(f.target.value.trim());
    f.target_box.firstChild.textContent=k==='http'?'URL':k==='dns'?'Host name':'Host name or IP address';f.target.placeholder=k==='http'?'https://intranet.example.com/health':k==='dns'?'intranet.example.com':'server.example.com';f.answer_box.hidden=k!=='dns';
    f.port_box.hidden=!(k==='tcp'||k==='cert');f.port.placeholder=k==='cert'?'443':'';f.expect_box.hidden=f.keyword_box.hidden=k!=='http';f.slow_ms_box.hidden=k==='cert';
    f.cert_warning_days_box.hidden=f.cert_critical_days_box.hidden=f.verify_tls_box.hidden=!(k==='cert'||https);
    const r=cfg?.cert_rules||[30,7];f.cert_warning_days.placeholder=r[0]===null?'Off':String(r[0]);f.cert_critical_days.placeholder=r[1]===null?'Off':String(r[1]);}
  f.kind.addEventListener('change',shape);f.target.addEventListener('input',shape);
  function open(p){editing=p?.id||null;title.textContent=p?'Edit probe':'Add probe';testOut.textContent='';
    const d={kind:'http',interval:1,timeout:10,severity:'critical',verify_tls:true,enabled:true,expect:'200-399',...(p||{})};
    for(const k of ['name','target','port','expect','keyword','answer','slow_ms','timeout','cert_warning_days','cert_critical_days'])f[k].value=d[k]??'';
    f.kind.value=d.kind;f.interval.value=String(d.interval);f.severity.value=d.severity;f.verify_tls.checked=d.verify_tls;f.enabled.checked=d.enabled;
    if(!p&&f.kind.value==='cert')f.port.value=443;form.hidden=false;shape();f.name.focus();}
  function read(){const k=f.kind.value,num=x=>x.value.trim()===''?null:Number(x.value);const p={id:editing,name:f.name.value.trim(),kind:k,target:f.target.value.trim(),interval:Number(f.interval.value),timeout:num(f.timeout)??10,severity:f.severity.value,enabled:f.enabled.checked,verify_tls:f.verify_tls.checked};
    if(k==='tcp'||k==='cert')p.port=num(f.port);if(k==='http'){p.expect=f.expect.value.trim()||'200-399';p.keyword=f.keyword.value;}if(k==='dns')p.answer=f.answer.value.trim();if(k!=='cert')p.slow_ms=num(f.slow_ms);
    if(!f.cert_warning_days_box.hidden){p.cert_warning_days=num(f.cert_warning_days);p.cert_critical_days=num(f.cert_critical_days);}return p;}
  addBtn.addEventListener('click',()=>open(null));cancel.addEventListener('click',()=>{form.hidden=true;editing=null;});
  test.addEventListener('click',async()=>{test.disabled=true;testOut.replaceChildren(n('span','','Testing from the server…'));try{const r=(await call('/updates/api/probes',{action:'test',probe:read()})).result;testOut.replaceChildren(pill(r.level,r.level),document.createTextNode(' '+r.status+(Number.isFinite(r.ms)?' · '+ms(r.ms):'')+(Number.isFinite(r.cert_days)?' · certificate: '+r.cert_days+' days left':'')));}catch(e){testOut.replaceChildren(pill('critical','Error'),document.createTextNode(' '+e.message));}test.disabled=false;});
  save.addEventListener('click',async()=>{save.disabled=true;try{cfg=await call('/updates/api/probes',{action:'save',probe:read()});form.hidden=true;editing=null;say('Saved. Sentinel checks the probe within a minute.','good');render();}catch(e){testOut.replaceChildren(pill('critical','Not saved'),document.createTextNode(' '+e.message));}save.disabled=false;});
  function say(text,state){msg.textContent=text||'';msg.dataset.state=state||'';}
  function strip(days){const s=n('div','pr-strip');const by=new Map((days||[]).map(d=>[d.ts,d.up]));const today=Math.floor(Date.now()/86400000)*86400;
    for(let i=29;i>=0;i--){const t=today-i*86400,v=by.get(t),b=n('i',v===undefined?'pr-none':v>=99.9?'pr-healthy':v>=99?'pr-warning':'pr-critical');b.title=new Date(t*1000).toLocaleDateString()+': '+(v===undefined?'no checks':pct(v)+' up');s.append(b);}return s;}
  function remove(p,btn){if(btn.dataset.armed!=='1'){btn.dataset.armed='1';btn.textContent='Confirm delete';setTimeout(()=>{btn.dataset.armed='';btn.textContent='Delete';},4000);return;}
    btn.disabled=true;call('/updates/api/probes',{action:'delete',id:p.id}).then(d=>{cfg=d;say('Deleted '+p.name+'. An open incident for it is closed at the next check.','good');render();}).catch(e=>{btn.disabled=false;say(e.message,'warn');});}
  function render(){
    const edit=cfg?.can_edit===true;addBtn.hidden=!edit;
    const byId=new Map((live?.probes||[]).map(r=>[r.id,r]));
    const rows=(cfg?cfg.probes:(live?.probes||[])).map(p=>({...p,...(byId.get(p.id)||{level:p.enabled===false?'disabled':'unknown',status:p.enabled===false?'Paused':'Waiting for the first check'}),config:p}));
    const on=rows.filter(r=>r.enabled!==false),down=on.filter(r=>r.up===false).length,warn=on.filter(r=>r.level==='warning').length,u=on.map(r=>r.uptime?.['30']).filter(Number.isFinite);
    const kpi=(label,value,detail,level)=>{const a=n('article','card kpi');if(level)a.dataset.level=level;return add(a,n('div','label',label),n('div','value',value),n('div','detail',detail));};
    kpis.replaceChildren(kpi('Probes',String(on.length),rows.length-on.length?`${rows.length-on.length} paused`:'Enabled',on.length?'healthy':'unknown'),kpi('Down',String(down),'Failing now',down?'critical':on.length?'healthy':'unknown'),kpi('Warnings',String(warn),'Slow, losing replies or certificate expiring',warn?'warning':on.length?'healthy':'unknown'),kpi('Uptime, 30 days',u.length?pct(u.reduce((a,b)=>a+b,0)/u.length):'—','Average of the enabled probes',u.length?'healthy':'unknown'));
    if(live?.probe_error||cfg?.error)say(live?.probe_error||cfg.error,'warn');
    if(!rows.length){list.replaceChildren(n('p','pr-empty',edit?'No probes yet. Add a website, a TCP port, a ping target or a certificate to check.':'No probes yet. An administrator can add them here.'));return;}
    const t=n('table','pr-table'),tr=n('tr');for(const h of ['Status','Probe','Result','Response','24 h','7 days','30 days','90 days','Last 30 days','Certificate','Checked',''])tr.append(n('th','',h));
    const body=n('tbody');
    for(const r of rows){const row=n('tr'),td=(...c)=>{const d=n('td');d.append(...c.map(x=>x instanceof Node?x:document.createTextNode(String(x??'—'))));row.append(d);return d;};
      td(pill(r.level,r.level==='disabled'?'paused':r.up===false?'down':r.level));
      td(n('strong','',r.name),n('small','',(KIND[r.kind]||r.kind)+' · '+r.target+(r.port&&r.kind!=='http'?':'+r.port:'')+' · every '+(EVERY[r.interval]||r.interval+' min')));
      td(r.status);td(ms(r.ms));for(const k of ['1','7','30','90'])td(pct(r.uptime?.[k]));td(strip(r.days));
      td(Number.isFinite(r.cert_days)?(r.cert_days<0?'Expired':r.cert_days+' days'):'—');td(when(r.checked));
      const act=td();if(edit){const e=n('button','button secondary','Edit'),d=n('button','button secondary','Delete');e.type=d.type='button';e.addEventListener('click',()=>open(r.config));d.addEventListener('click',()=>remove(r,d));act.append(e,d);}
      body.append(row);}
    t.append(add(n('thead'),tr),body);list.replaceChildren(add(n('div','pr-wrap'),t),n('small','pr-note','Uptime counts the checks that answered as expected; a slow answer or a certificate that expires soon still counts as up. Long ranges come from hourly and daily averages.'));}
  async function refresh(full){try{if(full||!cfg)cfg=await call('/updates/api/probes');}catch(e){say(e.message,'warn');}
    try{const r=await fetch('/api/sentinel',{cache:'no-store',credentials:'same-origin'});if(r.ok)live=await r.json();}catch{}render();}
  const seen=()=>{clearInterval(timer);if(location.hash==='#probes'){refresh(true);timer=setInterval(()=>{if(!document.hidden&&form.hidden)refresh(false);},15000);}};
  window.addEventListener('hashchange',seen);seen();
}

/* ---- Settings → Metric history ---- */
const settings=$('settings');
if(settings){
  const box=n('div','panel hx-content-panel pr-history');box.id='hx-history-settings';
  const NAMES={raw_days:['Every sample','1-minute resolution'],hourly_days:['Hourly averages','average, peak and low per hour'],daily_days:['Daily averages','average, peak and low per day']};
  const inputs={},status=n('p','hx-enroll-status');status.setAttribute('role','status');
  const grid=n('div','pr-fields');
  for(const [k,[label,help]] of Object.entries(NAMES)){const i=n('input');i.type='number';i.id='hx-hist-'+k;inputs[k]=i;const l=add(n('label','pr-field'),n('span','',label+' (days)'),i,n('small','',help));l.htmlFor=i.id;grid.append(l);}
  const btn=n('button','button','Save history settings');btn.type='button';
  add(box,n('h2','','Metric history'),n('p','','How long Performance history, device charts and probe uptime keep their data. Older samples are folded into hourly and then daily averages, so long ranges stay small on disk.'),grid,add(n('div','hx-actions'),btn),status);
  const anchor=[...settings.querySelectorAll(':scope>.panel')].pop();if(anchor)anchor.before(box);else settings.append(box);
  async function load(){try{const d=await call('/updates/api/history');for(const [k,i] of Object.entries(inputs)){i.value=d.settings[k];i.min=d.limits[k][0];i.max=d.limits[k][1];i.disabled=!d.can_edit;}btn.hidden=!d.can_edit;}catch(e){status.textContent=e.message;status.dataset.state='warn';}}
  btn.addEventListener('click',async()=>{btn.disabled=true;try{const body={};for(const [k,i] of Object.entries(inputs))body[k]=Number(i.value);await call('/updates/api/history',body);status.textContent='Saved. The collectors use it from their next run.';status.dataset.state='good';}catch(e){status.textContent=e.message;status.dataset.state='warn';}btn.disabled=false;});
  const seen=()=>{if(location.hash==='#settings')load();};window.addEventListener('hashchange',seen);seen();
}
})();
