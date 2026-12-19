/* HX RMM ALERTS 1.0: one list of everything that is wrong now (#alerts), a count in the sidebar, and the device page's
 * Alerts tab. Source: GET /api/incidents (grouped incidents with acknowledge, client-restricted by the server) when
 * the server has it; otherwise the open Sentinel incidents of GET /api/sentinel, grouped here by device or category.
 * Acknowledge: POST /api/incidents {action:'ack'|'unack', key, note}. Sentinel incidents close themselves after two
 * good checks, so there is nothing to reset by hand. Thresholds: Settings › Warnings & thresholds (and Policies). */
(()=>{'use strict';
const $=id=>document.getElementById(id);
const n=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
const add=(p,...c)=>{p.append(...c.filter(x=>x!==null&&x!==undefined&&x!==false));return p;};
const NAME=/^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/;
const CAT={backup:'Backups',cluster:'Cluster',collector:'HyperX RMM',rmm:'HyperX RMM',https:'Endpoints',probe:'Uptime probes',rep:'Replication',storage:'Storage',tls:'Certificates',netdev:'Network devices',automation:'Automation'};
const DEVKEY=new Set(['agent','ops','patch','baseline','posture','checks','vuln']);
const RANK={critical:0,warning:1};
let D=null,at=0,busy=null,C=null,cAt=0,canAck=false,ro=false;
const when=s=>Number.isFinite(s)&&s>0?new Date(s*1000).toLocaleString():'—';
const since=s=>{if(!Number.isFinite(s))return '—';const d=Math.max(0,Date.now()/1000-s);return d<90?'now':d<5400?Math.round(d/60)+' min':d<129600?Math.round(d/3600)+' h':Math.round(d/86400)+' d';};
function devLink(name){const a=n('a','hxal-dev',name);a.href='#device/'+encodeURIComponent(name)+'/agents';return a;}
function fromSentinel(s){const g=new Map();
 for(const x of s.incidents||[]){const pre=String(x.key||'').split(':')[0],dev=DEVKEY.has(pre)&&NAME.test(String(x.subject||''))?String(x.subject).toUpperCase():null;
  const name=dev||CAT[pre]||'Other';if(!g.has(name))g.set(name,{group:name,device:dev,worst:'warning',incidents:[]});const e=g.get(name);
  e.incidents.push({key:x.key,subject:x.subject,level:x.level,message:x.message,first:x.first,last:x.last,observation:x.observation,ack:null});if(x.level==='critical')e.worst='critical';}
 const groups=[...g.values()].map(e=>({...e,count:e.incidents.length}));groups.sort((a,b)=>(RANK[a.worst]??9)-(RANK[b.worst]??9)||b.count-a.count||a.group.localeCompare(b.group));
 return {schema:1,sampled:s.sampled,stale:Date.now()/1000-(s.sampled||0)>180,groups,source:'sentinel'};}
async function get(url){const r=await fetch(url,{cache:'no-store',credentials:'same-origin',signal:AbortSignal.timeout(15000)});if(r.status===401){location.replace('/auth/');throw Error('Signed out');}
 let d=null;try{d=await r.json();}catch(e){}if(!r.ok){const e=Error((d&&d.error)||'Unavailable ('+r.status+')');e.status=r.status;throw e;}return d;}
async function load(force){if(!force&&D&&Date.now()-at<20000)return D;if(busy)return busy;
 busy=(async()=>{try{try{D=await get('/api/incidents');D.source='incidents';canAck=true;}catch(e){if(e.status!==404)throw e;D=fromSentinel(await get('/api/sentinel'));canAck=false;}D.error=null;}
  catch(e){D={groups:[],error:e.message};}finally{at=Date.now();busy=null;}badge();return D;})();return busy;}
async function clients(){if(C&&Date.now()-cAt<60000)return C;try{C=await get('/api/clients');cAt=Date.now();}catch(e){C=null;}return C;}
function open(){return (D&&D.groups||[]).flatMap(g=>g.incidents.map(i=>({...i,group:g.group,device:g.device}))).filter(i=>i.observation!=='maintenance');}
function badge(){const b=$('hx-al-badge');if(!b)return;const l=open().filter(i=>!i.ack),c=l.filter(i=>i.level==='critical').length;b.hidden=!l.length;b.textContent=l.length>99?'99+':String(l.length);b.dataset.level=c?'critical':'warning';b.title=c+' critical · '+(l.length-c)+' warning';}
async function ack(i,btn,note,hours){btn.disabled=true;try{const r=await fetch('/api/incidents',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json','X-HX-Incidents':'1'},body:JSON.stringify(i.ack?{action:'unack',key:i.key}:{action:'ack',key:i.key,note:note||'',...(hours?{hours}:{})})});
  let d={};try{d=await r.json();}catch(e){}if(!r.ok)throw Error(d.error||'Not saved ('+r.status+')');await load(true);draw();drawDevice();}catch(e){btn.disabled=false;btn.textContent=e.message;}}
/* HX ALERTS 1.1: acknowledge with a note, until it resolves or for a while (snooze). */
function ackForm(i,cell){const f=n('form','hxal-ackform'),note=n('input'),hrs=n('select'),save=n('button','button hxal-btn','Save'),cancel=n('button','button secondary hxal-btn','Cancel');
 note.type='text';note.maxLength=200;note.placeholder='Note (optional)';note.setAttribute('aria-label','Note');hrs.setAttribute('aria-label','How long');
 hrs.append(new Option('Until it resolves',''),...[[1,'1 hour'],[4,'4 hours'],[8,'8 hours'],[24,'1 day'],[72,'3 days']].map(([h,t])=>new Option('Snooze '+t,String(h))));
 save.type='submit';cancel.type='button';cancel.addEventListener('click',()=>draw().then(drawDevice));
 f.addEventListener('submit',e=>{e.preventDefault();ack(i,save,note.value.trim(),hrs.value?Number(hrs.value):0);});
 f.append(note,hrs,save,cancel);cell.replaceChildren(f);note.focus();}
function row(i,showDev){const tr=n('tr');tr.dataset.level=i.level;
 const lv=n('td');lv.append(n('span','hxal-pill hxal-'+(i.level==='critical'?'bad':'warn'),i.level==='critical'?'Critical':'Warning'));
 const same=i.device&&String(i.subject).toUpperCase()===i.device.toUpperCase();const what=n('td');add(what,same?n('b','',i.message):n('b','',i.subject),same?null:n('div','muted small',i.message),i.ack?n('div','hxal-ack',(i.ack.until?'Snoozed until '+when(i.ack.until)+' by ':'Acknowledged by ')+i.ack.by+' · '+when(i.ack.at)+(i.ack.note?' · '+i.ack.note:'')):null,i.flapping?n('span','hxal-pill hxal-muted','Flapping'):null,i.observation==='unavailable'?n('div','muted small','No fresh reading: the last state is shown'):null);
 const tds=[lv];if(showDev){const d=n('td');d.append(i.device?devLink(i.device):n('span','',i.group));tds.push(d);}
 tds.push(what,n('td','',since(i.first)));const act=n('td');
 if(canAck&&!ro){const b=n('button','button secondary hxal-btn',i.ack?(i.ack.until?'End snooze':'Unacknowledge'):'Acknowledge…');b.type='button';b.addEventListener('click',()=>i.ack?ack(i,b):ackForm(i,act));act.append(b);}
 tds.push(act);tr.append(...tds);return tr;}
function table(list,showDev,empty){if(!list.length)return n('p','hd-empty muted',empty);const t=n('table','hxal-table'),h=n('thead'),hr=n('tr');
 for(const x of ['Severity',...(showDev?['Device or area']:[]),'Alert','Open for',''])hr.append(n('th','',x));h.append(hr);const b=n('tbody');for(const i of list)b.append(row(i,showDev));t.append(h,b);return t;}
async function draw(){const root=$('hxal');if(!root||$('alerts').hidden)return;await load(false);const S=await clients();
 const sev=$('hxal-sev').value,q=$('hxal-q').value.trim().toLowerCase(),cl=$('hxal-client'),showAck=$('hxal-acked').checked;
 if(S&&S.clients&&S.clients.length>1&&!S.selected){cl.hidden=false;if(cl.options.length!==S.clients.length+1){const v=cl.value;cl.replaceChildren(new Option('All clients',''),...S.clients.map(c=>new Option(c.name,String(c.id))));cl.value=v;}}else{cl.hidden=true;cl.value='';}
 const of=S&&S.devices?new Map(Object.entries(S.devices).map(([h,v])=>[h.toUpperCase(),v.client])):new Map();
 const list=open().filter(i=>(!sev||i.level===sev)&&(showAck||!i.ack)&&(!cl.value||(i.device&&String(of.get(i.device.toUpperCase())??(S&&S.default))===cl.value))&&(!q||[i.subject,i.message,i.group].join(' ').toLowerCase().includes(q)))
  .sort((a,b)=>(RANK[a.level]??9)-(RANK[b.level]??9)||(a.first||0)-(b.first||0));
 const all=open(),crit=all.filter(i=>i.level==='critical'&&!i.ack).length,warn=all.filter(i=>i.level==='warning'&&!i.ack).length,acked=all.filter(i=>i.ack).length,devs=new Set(all.filter(i=>i.device).map(i=>i.device)).size;
 const kpi=(l,v,lev)=>{const e=add(n('div','hdx-stat'),n('span','',l),n('b','',v));if(lev)e.dataset.level=lev;return e;};
 $('hxal-kpis').replaceChildren(kpi('Critical',crit,crit?'critical':'healthy'),kpi('Warning',warn,warn?'warning':'healthy'),kpi('Devices affected',devs),kpi('Acknowledged',canAck?acked:'—'));
 $('hxal-state').textContent=D.error?'Unavailable: '+D.error:(D.stale?'Stale · ':'')+'Checked '+when(D.sampled)+(D.source==='sentinel'?' · Sentinel incidents':'');
 $('hxal-ack-wrap').hidden=!canAck;
 root.replaceChildren(table(list,true,D.error?'Alerts are unavailable right now.':all.length?'No alerts match the filter.':'Nothing needs attention. Sentinel raises an alert after two bad checks in a row and clears it after two good ones.'));}
async function drawDevice(){const box=$('hdx-alerts');if(!box)return;const m=/^#device\/([A-Za-z0-9][A-Za-z0-9-]{0,63})\//.exec(location.hash);
 const b=document.querySelector('#device [data-hd-tab="alerts"]');if(!m){return;}const name=decodeURIComponent(m[1]).toUpperCase();await load(false);
 const mine=open().filter(i=>i.device&&i.device.toUpperCase()===name);if(b){let c=b.querySelector('b');if(!c){c=n('b','hxal-tabcount');b.append(c);}c.textContent=mine.length?String(mine.length):'';}
 if(b&&b.getAttribute('aria-pressed')!=='true')return;
 const a=n('article','panel hd-panel');add(a,add(n('div','hd-panel-head'),add(n('div'),n('h2','','Active alerts'),n('p','','Open alerts about this device. Thresholds: Settings › Warnings & thresholds.'))),
  table(mine,false,D.error?'Alerts are unavailable: '+D.error:'No open alerts on this device.'),Object.assign(n('a','button secondary hdx-link','All alerts'),{href:'#alerts'}));box.replaceChildren(a);}
function init(){
 ro=typeof window.hxReadOnly==='function'&&window.hxReadOnly()===true;
 for(const id of ['hxal-sev','hxal-client','hxal-acked'])$(id)&&$(id).addEventListener('change',draw);$('hxal-q')&&$('hxal-q').addEventListener('input',draw);
 $('hxal-refresh')&&$('hxal-refresh').addEventListener('click',async()=>{await load(true);draw();});
 window.addEventListener('hashchange',()=>{draw();drawDevice();});
 document.addEventListener('click',e=>{if(e.target.closest('#device [data-hd-tab]'))setTimeout(drawDevice,0);});
 document.addEventListener('visibilitychange',()=>{if(!document.hidden)load(false).then(()=>{draw();drawDevice();});});
 setInterval(()=>{if(!document.hidden&&!document.querySelector('.hxal-ackform'))load(true).then(()=>{draw();drawDevice();});},60000);
 load(false).then(()=>{draw();drawDevice();});}
window.hxAlertCenter={load,open:()=>open(),table:(list)=>table(list,true,'Nothing needs attention.')};
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
})();
