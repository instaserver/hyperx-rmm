/* HX RMM DASHBOARD 1.0: the Dashboard's "By client" panel. One row per client with its devices, how many are online and
 * its open alerts, from the same device rows the Dashboard already draws (app.js calls window.hxDashboard) and
 * the device-to-client map of /api/clients. Shown only when there is more than one client and no client is selected;
 * "Show only" sets the client switcher in the header, which narrows every page. */
(()=>{'use strict';
const $=id=>document.getElementById(id);
const n=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined&&text!==null)e.textContent=String(text);return e;};
let C=null,cAt=0,loading=null,rows=null;
async function clients(){if(Date.now()-cAt<60000&&C)return C;if(loading)return loading;
 loading=(async()=>{try{const r=await fetch('/api/clients',{cache:'no-store',credentials:'same-origin',signal:AbortSignal.timeout(10000)});if(r.ok){C=await r.json();cAt=Date.now();}}catch(e){}finally{loading=null;}return C;})();return loading;}
function box(){let b=$('hx-by-client');if(b)return b;const k=$('kpis');if(!k)return null;
 const head=n('div','sectionhead');head.id='hx-by-client-head';head.append(n('h2','','By client'),Object.assign(n('a','','Clients & sites →'),{href:'#clients'}));
 b=n('div','panel tablewrap hx-by-client');b.id='hx-by-client';k.after(head,b);return b;}
function pick(id){const sel=document.querySelector('#hx-client-switch select');if(!sel)return;sel.value=String(id);sel.dispatchEvent(new Event('change',{bubbles:true}));}
async function draw(){
 if(!rows||!(location.hash===''||location.hash==='#overview'))return;
 const S=await clients();const b=box();if(!b)return;const head=$('hx-by-client-head');
 const show=!!S&&Array.isArray(S.clients)&&S.clients.length>1&&!S.selected;b.hidden=head.hidden=!show;if(!show)return;
 const of=new Map(Object.entries(S.devices||{}).map(([h,v])=>[h.toUpperCase(),v.client]));
 const stat=new Map(S.clients.map(c=>[c.id,{c,total:0,online:0,critical:0,warning:0,update:0}]));
 for(const r of rows){const s=stat.get(of.get(String(r.name).toUpperCase())??S.default);if(!s)continue;s.total++;if(r.online===true)s.online++;if(r.status==='update_available')s.update++;}
 // Critical and warning: open, unacknowledged alerts about the client's devices (the same list as the Alerts page).
 const A=window.hxAlertCenter;if(A){await A.load(false);for(const i of A.open()){if(i.ack||!i.device)continue;const s=stat.get(of.get(i.device.toUpperCase())??S.default);if(!s)continue;if(i.level==='critical')s.critical++;else s.warning++;}}
 const t=n('table','hx-by-client-table'),th=n('thead'),hr=n('tr');for(const h of ['Client','Sites','Devices','Online','Critical alerts','Warning alerts','Agent updates',''])hr.append(n('th','',h));th.append(hr);
 const tb=n('tbody');
 for(const s of [...stat.values()].sort((a,b)=>b.critical-a.critical||b.warning-a.warning||a.c.name.localeCompare(b.c.name))){
  const tr=n('tr');const nm=n('td');nm.append(n('b','',s.c.name));
  const cell=(v,cls)=>{const td=n('td',v&&cls?cls:'',v);tr.append(td);};
  tr.append(nm);cell((s.c.sites||[]).length||'—');cell(s.total);cell(s.total?s.online+' / '+s.total:'—',s.online<s.total?'hx-bc-warn':'');
  cell(s.critical,'hx-bc-bad');cell(s.warning,'hx-bc-warn');cell(s.update,'hx-bc-warn');
  const td=n('td');if(document.querySelector('#hx-client-switch select')&&s.total){const btn=n('button','button secondary hx-bc-only','Show only');btn.type='button';btn.addEventListener('click',()=>pick(s.c.id));td.append(btn);}tr.append(td);tb.append(tr);}
 t.append(th,tb);b.replaceChildren(t);}
async function attention(){const A=window.hxAlertCenter;if(!A)return;const k=$('kpis');if(!k)return;let b=$('hx-dash-alerts');
 if(!b){const head=n('div','sectionhead');head.id='hx-dash-alerts-head';head.append(n('h2','','Needs attention'),Object.assign(n('a','','All alerts →'),{href:'#alerts'}));b=n('div','panel tablewrap');b.id='hx-dash-alerts';k.after(head,b);}
 await A.load(false);const list=A.open().filter(i=>!i.ack).sort((a,c)=>(a.level==='critical'?0:1)-(c.level==='critical'?0:1)||(a.first||0)-(c.first||0));
 b.replaceChildren(A.table(list.slice(0,6)));if(list.length>6)b.append(n('p','muted hx-devices-more','Showing 6 of '+list.length+' open alerts.'));}
window.hxDashboard=fr=>{rows=fr;draw();if(location.hash===''||location.hash==='#overview')attention();};
window.addEventListener('hashchange',()=>{draw();if(location.hash===''||location.hash==='#overview')attention();});
})();
