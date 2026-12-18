/* HX DATA 1.0: Administration › Settings › Data kept on this server. What takes disk space on the server, how long each
   kind is kept and the page where that is set (Update Center counts it, read-only). */
(()=>{'use strict';
const $=id=>document.getElementById(id);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=String(text);return e;};
const size=b=>{if(!b)return '0 B';const u=['B','KB','MB','GB','TB'];let i=0;while(b>=1024&&i<u.length-1){b/=1024;i++;}return (b>=10||i===0?Math.round(b):b.toFixed(1))+' '+u[i];};
let busy=false;
function mount(){const after=$('hx-networks');if(!after||$('hx-data'))return null;
 const p=el('div','panel hx-content-panel');p.id='hx-data';
 const head=el('div','hx-data-head'),btn=el('button','button secondary','Count again');btn.type='button';
 head.append(el('h2','','Data kept on this server'),btn);
 const note=el('p','','What takes space on this server, how long each kind is kept, and where to change it. Nothing is deleted from here.');
 const disks=el('p','hx-data-disks'),body=el('div','tablewrap'),status=el('p','hx-data-status');status.setAttribute('role','status');
 p.append(head,note,disks,body,status);after.after(p);btn.addEventListener('click',()=>load(true));return p;}
async function load(fresh){const p=$('hx-data')||mount();if(!p||busy)return;busy=true;
 const [disks,body,status]=[p.querySelector('.hx-data-disks'),p.querySelector('.tablewrap'),p.querySelector('.hx-data-status')];
 status.textContent=fresh?'Counting…':'Loading…';
 try{const r=await fetch('/updates/api/storage'+(fresh?'?fresh=1':''),{headers:{'X-HX-Update':'1'},cache:'no-store',credentials:'same-origin'});
  const d=await r.json().catch(()=>({}));if(!r.ok)throw Error(d.error||'Not available ('+r.status+')');
  disks.replaceChildren(...(d.disks||[]).map(x=>{const pct=x.total?Math.round(100*x.used/x.total):0;const s=el('span',pct>=90?'hx-data-bad':pct>=80?'hx-data-warn':'',x.path+': '+size(x.free)+' free of '+size(x.total)+' ('+pct+'% used)');return s;}));
  const t=el('table'),h=el('thead'),hr=el('tr');for(const x of ['What','Size','Kept',''])hr.append(el('th','',x));h.append(hr);
  const tb=el('tbody');const rows=(d.areas||[]).slice().sort((a,b)=>b.bytes-a.bytes);
  for(const a of rows){const tr=el('tr');const link=el('td');if(a.page){const l=el('a','','Open');l.href='#'+a.page;link.append(l);}
   tr.append(el('td','',a.label),el('td','hx-data-num',size(a.bytes)),el('td','muted',a.kept),link);tb.append(tr);}
  t.append(h,tb);body.replaceChildren(t);
  status.textContent='Counted '+new Date(d.checked*1000).toLocaleString()+(d.complete?'':' · a very large tree was only partly counted, so some sizes are "at least"');
 }catch(e){status.textContent=e.message;}finally{busy=false;}}
function onRoute(){if(location.hash==='#settings')load(false);}
function init(){mount();onRoute();window.addEventListener('hashchange',onRoute);}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
})();
