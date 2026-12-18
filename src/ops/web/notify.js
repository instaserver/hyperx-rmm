// Administration → Notifications: delivery channels, routing, quiet hours, the daily digest and "Send test".
// Update Center (root) reads and writes /etc/hyperx-rmm/notify.json; secrets never come back to the browser.
(()=>{'use strict';
const page=document.getElementById('events'),filter=document.getElementById('hx-notification-filter');if(!page||!filter)return;
const API='/updates/api/notifications',H={'X-HX-Update':'1'};
const CH={
  smtp:{title:'E-mail',help:'Sends through your mail server. TLS is required (STARTTLS or SSL/TLS).',fields:[
    ['host','Mail server','text','smtp.example.com'],['port','Port','number','587'],
    ['security','Security','select',[['starttls','STARTTLS (usually port 587)'],['ssl','SSL/TLS (usually port 465)']]],
    ['username','User name (optional)','text','rmm@example.com'],['password','Password','secret',''],
    ['from','Sender address','text','rmm@example.com'],['to','Recipients (one per line)','list','ops@example.com']]},
  teams:{title:'Microsoft Teams',help:'A Teams workflow webhook: in Teams, add the workflow "Post to a channel when a webhook request is received" and paste its address.',fields:[
    ['url','Workflow address','secret','https://…']]},
  ntfy:{title:'ntfy',help:'Push notices to phones and desktops through ntfy.sh or your own ntfy server. Severity sets the ntfy priority.',fields:[
    ['url','Server','text','https://ntfy.sh'],['topic','Topic','text','hyperx-alerts'],['token','Access token (optional)','secret','tk_…']]},
  gotify:{title:'Gotify',help:'Your own Gotify server. Create an application in Gotify and paste its token. Severity sets the Gotify priority.',fields:[
    ['url','Server','text','https://gotify.example.com'],['token','Application token','secret','']]},
  discord:{title:'Discord',help:'A Discord channel webhook (Channel settings → Integrations → Webhooks). Mentions in notices are never pinged.',fields:[
    ['url','Webhook address','secret','https://discord.com/api/webhooks/…']]},
  slack:{title:'Slack',help:'A Slack incoming webhook for one channel.',fields:[
    ['url','Webhook address','secret','https://hooks.slack.com/services/…']]},
  pushover:{title:'Pushover',help:'Pushover notices on phones and desktops. Create an application at pushover.net for its API token, and use your user key (or a group key). Critical notices get high priority; info is quiet.',fields:[
    ['token','Application API token','secret',''],['user','User or group key','secret','']]},
  matrix:{title:'Matrix',help:'Posts to a Matrix room through your homeserver. Use the access token of an account that has joined the room (a bot account is best); the room ID is under Room settings › Advanced.',fields:[
    ['url','Homeserver','text','https://matrix.example.com'],['room','Room ID','text','!AbCdEf:example.com'],['token','Access token','secret','']]},
  webhook:{title:'Signed webhook',help:'Posts JSON to your own service. Each request carries X-HyperX-Timestamp and X-HyperX-Signature (sha256= HMAC-SHA256 of "timestamp.body" with the signing secret).',fields:[
    ['url','Address','secret','https://hooks.example.com/hyperx'],['secret','Signing secret (16–256 characters)','secret','','generate']]},
  webpush:{title:'Browser push',help:'Notices on the phones and computers where someone turned on push (Push on this device, above). Each person turns it on in their own browser; nothing to fill in here. On iPhone and iPad it works in the app added to the Home Screen.',fields:[]},
};
const SEV=[['info','Everything (info and above)'],['warning','Warnings and critical'],['critical','Critical only']];
let state=null,dirty=false,busy=false,root=null,msg=null,saveBtn=null,routeBtn=null;const routeOut=document.createElement('div');routeOut.className='hx-nf-result';routeOut.setAttribute('role','status');
function el(tag,attrs,...kids){const e=document.createElement(tag);for(const[k,v]of Object.entries(attrs||{})){if(v===null||v===undefined||v===false)continue;if(k==='text')e.textContent=v;else if(k==='class')e.className=v;else if(k in e&&typeof v!=='string')e[k]=v;else e.setAttribute(k,v===true?'':v);}for(const k of kids.flat())if(k!==null&&k!==undefined)e.append(k);return e;}
function show(text,s){msg.textContent=text;msg.dataset.state=s||'';}
function field(name,f,c){
  const [key,label,type,ph,extra]=f,id=`hx-nf-${name}-${key}`;let input;
  if(type==='select'){input=el('select',{id});for(const[v,t]of ph)input.append(el('option',{value:v,text:t}));input.value=c[key]||ph[0][0];}
  else if(type==='list'){input=el('textarea',{id,rows:'2',spellcheck:'false',autocomplete:'off',placeholder:ph});input.value=(c[key]||[]).join('\n');}
  else if(type==='secret'){const set=c[key+'_set'];input=el('input',{id,type:'password',autocomplete:'new-password',spellcheck:'false',
      placeholder:set?('Saved'+(key==='url'&&c.url_hint?' ('+c.url_hint+')':'')+'. Leave blank to keep it.'):ph});}
  else{input=el('input',{id,type:type==='number'?'number':'text',spellcheck:'false',autocomplete:'off',placeholder:ph});input.value=c[key]??'';}
  input.dataset.key=key;input.dataset.type=type;
  const row=el('div',{class:'hx-nf-field'},el('label',{for:id,text:label}),input);
  if(extra==='generate'){const b=el('button',{type:'button',class:'button secondary',text:'Generate'});b.addEventListener('click',()=>{const a=new Uint8Array(32);crypto.getRandomValues(a);input.type='text';input.value=[...a].map(x=>x.toString(16).padStart(2,'0')).join('');touch();show('A new signing secret is in the box. Copy it to the receiving service, then save.','unknown');});row.append(b);}
  if(type==='secret'&&c[key+'_set']&&((name==='smtp'&&key==='password')||(name==='ntfy'&&key==='token'))){
    row.append(el('label',{class:'hx-nf-check'},el('input',{type:'checkbox','data-clear':key}),' Remove the saved value'));}
  return row;}
function card(name,c){
  const d=CH[name],held=(state.held||{})[name]||0,q=c.quiet_hours||null;
  const chip=el('span',{class:'hx-nf-chip','data-on':c.enabled?'1':'0',text:c.enabled?'On':'Off'});
  const heldChip=held?el('span',{class:'hx-nf-chip','data-on':'held',text:held+' held'}):null;
  const body=el('div',{class:'hx-nf-body'},el('p',{class:'hx-nf-help',text:d.help}),
    el('label',{class:'hx-nf-check'},el('input',{type:'checkbox','data-key':'enabled',checked:!!c.enabled}),' Send notices on this channel'),
    el('div',{class:'hx-nf-grid'},d.fields.map(f=>field(name,f,c))),
    el('h4',{text:'Routing'}),
    el('div',{class:'hx-nf-grid'},
      el('div',{class:'hx-nf-field'},el('label',{for:`hx-nf-${name}-sev`,text:'Send'}),(()=>{const s=el('select',{id:`hx-nf-${name}-sev`,'data-key':'min_severity'});for(const[v,t]of SEV)s.append(el('option',{value:v,text:t}));s.value=c.min_severity||'info';return s;})()),
      el('div',{class:'hx-nf-field'},el('label',{class:'hx-nf-check'},el('input',{type:'checkbox','data-key':'quiet',checked:!!q}),' Quiet hours'),
        el('span',{class:'hx-nf-times'},el('input',{type:'time','data-key':'quiet_start',value:q?q.start:'22:00','aria-label':'Quiet hours start'}),' to ',el('input',{type:'time','data-key':'quiet_end',value:q?q.end:'07:00','aria-label':'Quiet hours end'})))),
    el('label',{class:'hx-nf-check'},el('input',{type:'checkbox','data-key':'critical_in_quiet_hours',checked:c.critical_in_quiet_hours!==false}),' Critical notices still go out during quiet hours'),
    el('label',{class:'hx-nf-check'},el('input',{type:'checkbox','data-key':'digest',checked:!!c.digest}),' Daily digest: collect info and warning notices into one message a day (critical still goes out at once)'),
    el('div',{class:'hx-actions'},(()=>{const b=el('button',{type:'button',class:'button secondary',text:'Send test'});b.addEventListener('click',()=>test(name,b));return b;})(),el('span',{class:'hx-nf-result',role:'status'})));
  return el('details',{class:'hx-nf-card','data-channel':name,open:c.enabled||held?true:null},el('summary',{},el('strong',{text:d.title}),chip,heldChip),body);}
function render(){
  const order=state.channels_order||Object.keys(CH),tzs=(Intl.supportedValuesOf?Intl.supportedValuesOf('timeZone'):[]);
  const list=el('datalist',{id:'hx-nf-zones'},tzs.map(z=>el('option',{value:z})));
  root.replaceChildren(
    el('h2',{text:'Delivery channels'}),
    el('p',{text:'Where Sentinel incidents, failed patching actions and node maintenance notices go. Each channel picks which severities it sends, can stay quiet at night and can wait for one daily digest. Passwords, tokens and webhook addresses stay on the server and are never shown again.'}),
    el('div',{class:'hx-nf-grid'},
      el('div',{class:'hx-nf-field'},el('label',{for:'hx-nf-digest',text:'Daily digest time'}),el('input',{id:'hx-nf-digest',type:'time',value:state.digest_time||'08:00'})),
      el('div',{class:'hx-nf-field'},el('label',{for:'hx-nf-tz',text:'Time zone for quiet hours and the digest'}),el('input',{id:'hx-nf-tz',type:'text',list:'hx-nf-zones',spellcheck:'false',autocomplete:'off',placeholder:'The server’s time zone',value:state.timezone||''}),list)),
    ...order.filter(n=>CH[n]).map(n=>card(n,state.channels[n]||{})),
    el('div',{class:'hx-actions'},saveBtn=el('button',{type:'button',class:'button',text:'Save notification settings'}),
      routeBtn=el('button',{type:'button',class:'button secondary',text:'Send a test of each severity',title:'One info, one warning and one critical test notice, through each channel’s routing'})),
    routeOut,msg);
  routeBtn.addEventListener('click',()=>routing().catch(()=>{}));
  saveBtn.addEventListener('click',()=>save().catch(()=>{}));dirty=false;}
function touch(){dirty=true;}
function collect(){
  const out={digest_time:root.querySelector('#hx-nf-digest').value,timezone:root.querySelector('#hx-nf-tz').value.trim()};
  for(const det of root.querySelectorAll('.hx-nf-card')){
    const name=det.dataset.channel,c={},v=k=>det.querySelector(`[data-key="${k}"]`);
    for(const i of det.querySelectorAll('.hx-nf-grid [data-type]')){const k=i.dataset.key,t=i.dataset.type,x=i.value.trim();
      if(t==='number')c[k]=x===''?undefined:Number(x);else if(t==='list')c[k]=x.split(/[\s,;]+/).filter(Boolean);else if(t==='secret'){if(x)c[k]=x;}else c[k]=x;}
    for(const i of det.querySelectorAll('[data-clear]'))if(i.checked)c[i.dataset.clear+'_clear']=true;
    c.enabled=v('enabled').checked;c.min_severity=v('min_severity').value;c.critical_in_quiet_hours=v('critical_in_quiet_hours').checked;c.digest=v('digest').checked;
    c.quiet_hours=v('quiet').checked?{start:v('quiet_start').value,end:v('quiet_end').value}:null;
    out[name]=c;}
  return out;}
async function call(method,path,body){
  const r=await fetch(path,{method,headers:body?{...H,'Content-Type':'application/json'}:H,cache:'no-store',credentials:'same-origin',body:body?JSON.stringify(body):undefined});
  const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'The server refused the request (HTTP '+r.status+')');return d;}
async function save(){
  if(busy)return;busy=true;saveBtn.disabled=true;show('Saving…','unknown');
  try{state=await call('POST',API,collect());render();show('Saved.','good');}
  catch(e){show(e.message,'warn');throw e;}
  finally{busy=false;if(saveBtn)saveBtn.disabled=false;}}
async function test(name,b){
  const out=b.parentElement.querySelector('.hx-nf-result');b.disabled=true;
  try{
    if(dirty){out.textContent='Saving first…';await save();b=root.querySelector(`[data-channel="${name}"] .hx-actions button`);}
    const o=root.querySelector(`[data-channel="${name}"] .hx-nf-result`);o.textContent='Sending…';o.dataset.state='';b.disabled=true;
    const d=await call('POST',API+'/test',{channel:name});
    o.textContent=d.ok?'Sent. Check that it arrived.':'Not sent: '+d.error;o.dataset.state=d.ok?'good':'warn';
  }catch(e){const o=root.querySelector(`[data-channel="${name}"] .hx-nf-result`);if(o){o.textContent=e.message;o.dataset.state='warn';}}
  finally{const bb=root.querySelector(`[data-channel="${name}"] .hx-actions button`);if(bb)bb.disabled=false;}}
// HX NOTIFY 1.1: where an info, a warning and a critical notice really go (minimum severity, quiet hours, digest).
async function routing(){
  if(busy)return;routeBtn.disabled=true;
  try{
    if(dirty){routeOut.textContent='Saving first…';await save();}
    routeOut.replaceChildren(el('p',{text:'Sending three test notices…'}));
    const d=await call('POST',API+'/test',{routing:true});
    routeOut.replaceChildren(el('ul',{},['info','warning','critical'].map(s=>el('li',{},el('b',{text:s[0].toUpperCase()+s.slice(1)+': '}),d.results[s]||'—'))));
  }catch(e){routeOut.replaceChildren(el('p',{text:e.message}));}
  finally{if(routeBtn)routeBtn.disabled=false;}}
async function load(){
  if(dirty||busy)return;
  try{state=await call('GET',API);render();}
  catch(e){root.replaceChildren(el('h2',{text:'Delivery channels'}),msg);show(e.message,'warn');}}
function init(){
  root=el('div',{class:'panel hx-content-panel',id:'hx-notify'});msg=el('p',{class:'hx-enroll-status',role:'status'});
  root.addEventListener('input',touch);root.addEventListener('change',touch);
  filter.before(root);
  const p=filter.querySelector('p');if(p)p.textContent='Filter the activity feed below by severity.';}
function seen(){const on=location.hash==='#notifications';if(!root&&on)init();if(root){root.hidden=!on;if(on)load();}}
window.addEventListener('hashchange',seen);seen();
})();
