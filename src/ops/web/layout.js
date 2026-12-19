/* HX RMM LAYOUT 2.0: quick search (Ctrl+K or /) over every page, every integration and every device.
 * Pages come from the sidebar (including integration pages that are not listed there); devices from /api/agent-fleet,
 * which the server already narrows to the clients this person may see. Nothing is changed from here: it only navigates. */
(()=>{'use strict';
const $=id=>document.getElementById(id);
const el=(tag,cls,text)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(text!==undefined)e.textContent=String(text);return e;};
const NAME=/^[A-Za-z0-9][A-Za-z0-9-]{0,63}$/;
let devices=[],devAt=0,items=[],sel=0,dlg=null,input=null,list=null,opener=null;
function pages(){
 const out=[];
 for(const a of document.querySelectorAll('#hx-sidebar a[data-tab]')){
  if(a.closest('[data-needs]')&&getComputedStyle(a.closest('[data-needs]')).display==='none')continue;
  if(a.matches('[data-needs]')&&getComputedStyle(a).display==='none')continue;
  const g=a.closest('.hx-nav-group'),label=(a.querySelector('span')||a).textContent.trim();
  out.push({kind:'Page',label,where:g?g.querySelector('.hx-group-button span').textContent.trim():a.dataset.group||'Workspace',href:'#'+a.dataset.tab});
 }
 return out;
}
function settings(){   /* HX FIND 1.0: settings that live on other pages (find.js) */
 const F=window.hxFind;if(!F)return [];const names=new Map(pages().map(p=>[p.href,p]));
 return F.SETTINGS.filter(([,h])=>names.has('#'+h)||h==='probes').map(([label,h,words])=>{const p=names.get('#'+h);return {kind:'Setting',label,where:p?p.where+' › '+p.label:'Monitoring › Uptime probes',href:'#'+h,words};});
}
async function loadDevices(){
 if(Date.now()-devAt<30000)return;devAt=Date.now();
 try{const r=await fetch('/api/agent-fleet',{cache:'no-store',credentials:'same-origin',signal:AbortSignal.timeout(8000)});if(!r.ok)return;const d=await r.json();
  devices=(d.agents||[]).filter(x=>NAME.test(String(x.name||''))).map(x=>({kind:'Device',label:x.name,where:[x.kind==='windows'?'Windows':x.kind==='linux'?'Linux':'',x.os_detail||x.os||''].filter(Boolean).join(' · ')||'Device',
   href:`#device/${encodeURIComponent(x.name)}/${x.kind==='windows'?'agents-windows':x.kind==='linux'?'agents-linux':'agents'}`}));
  if(dlg&&dlg.open)draw();}catch(e){/* devices are optional in the results */}
}
function score(it,q){const l=it.label.toLowerCase(),w=(it.where+' '+(it.words||'')).toLowerCase();if(!q)return it.kind==='Page'?1:0;if(l===q)return 100;if(l.startsWith(q))return 50;if(l.includes(q))return 20;if((w+' '+l).includes(q))return 5;
 const words=q.split(/\s+/).filter(Boolean);return words.length>1&&words.every(x=>(w+' '+l).includes(x))?3:0;}
function draw(){
 const q=input.value.trim().toLowerCase();
 items=[...pages(),...settings(),...devices].map(it=>[score(it,q),it]).filter(([s])=>s>0).sort((a,b)=>b[0]-a[0]||(a[1].kind===b[1].kind?0:a[1].kind==='Device'?-1:1)||a[1].label.localeCompare(b[1].label)).slice(0,12).map(([,it])=>it);
 sel=Math.min(sel,Math.max(0,items.length-1));
 list.replaceChildren(...items.map((it,i)=>{const li=el('li','hx-qs-item');li.id='hx-qs-'+i;li.setAttribute('role','option');li.setAttribute('aria-selected',String(i===sel));
  li.append(el('span','hx-qs-kind',it.kind),el('b','',it.label),el('small','',it.where));li.addEventListener('mousedown',e=>{e.preventDefault();go(i);});return li;}));
 if(!items.length)list.append(el('li','hx-qs-empty',q?'Nothing matches “'+input.value.trim()+'”.':'Type a device or page name.'));
 input.setAttribute('aria-activedescendant',items.length?'hx-qs-'+sel:'');
}
function go(i){const it=items[i];if(!it)return;close();location.hash=it.href;}
function close(){if(dlg&&dlg.open)dlg.close();}
function build(){
 dlg=el('dialog','hx-qs');dlg.setAttribute('aria-label','Search');
 input=el('input');input.type='search';input.placeholder='Search devices, pages and settings…';input.setAttribute('role','combobox');input.setAttribute('aria-controls','hx-qs-list');input.setAttribute('aria-expanded','true');input.autocomplete='off';
 list=el('ul','hx-qs-list');list.id='hx-qs-list';list.setAttribute('role','listbox');
 input.addEventListener('input',()=>{sel=0;draw();});
 input.addEventListener('keydown',e=>{if(e.key==='ArrowDown'){sel=Math.min(sel+1,items.length-1);draw();e.preventDefault();}else if(e.key==='ArrowUp'){sel=Math.max(sel-1,0);draw();e.preventDefault();}else if(e.key==='Enter'){go(sel);e.preventDefault();}});
 dlg.addEventListener('click',e=>{if(e.target===dlg)close();});
 dlg.addEventListener('close',()=>{if(opener&&opener.focus)opener.focus();});
 dlg.append(input,list,el('p','hx-qs-hint','↑ ↓ to choose · Enter to open · Esc to close'));document.body.append(dlg);
}
function open(){if(!dlg)build();if(dlg.open)return;opener=document.activeElement;input.value='';sel=0;draw();dlg.showModal();input.focus();loadDevices();}
function init(){
 const head=document.querySelector('.top .headright');
 if(head&&!$('hx-qs-open')){const b=el('button','button secondary hx-qs-open');b.id='hx-qs-open';b.type='button';b.setAttribute('aria-keyshortcuts','Control+K');
  b.append(el('span','','Search'),el('kbd','','Ctrl K'));b.addEventListener('click',open);head.prepend(b);}
 document.addEventListener('keydown',e=>{
  const t=e.target,typing=t&&(t.isContentEditable||/^(INPUT|TEXTAREA|SELECT)$/.test(t.tagName));
  if((e.ctrlKey||e.metaKey)&&!e.altKey&&e.key.toLowerCase()==='k'){e.preventDefault();open();}
  else if(e.key==='/'&&!typing&&!e.ctrlKey&&!e.metaKey&&!e.altKey&&!document.querySelector('dialog[open]')){e.preventDefault();open();}
 });
}
/* Every page's eyebrow names where it sits in the sidebar (SECTION / PAGE), so a renamed or moved page never shows an
 * old menu name. Pages that build themselves later are fixed when they are opened. */
function eyebrows(){
 for(const a of document.querySelectorAll('#hx-sidebar a[data-tab]')){
  const sec=$(a.dataset.tab),eb=sec&&sec.querySelector('.pagehead .eyebrow');if(!eb)continue;
  const label=(a.querySelector('span')||a).textContent.trim();if(!label)continue;
  const g=a.closest('.hx-nav-group'),gl=g&&g.querySelector('.hx-group-button span');
  const text=((gl?gl.textContent.trim():a.dataset.group||'Workspace')+' / '+label).toUpperCase();
  if(eb.textContent!==text)eb.textContent=text;
 }
}
function initEyebrows(){eyebrows();window.addEventListener('hashchange',()=>setTimeout(eyebrows,50));setTimeout(eyebrows,1500);}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',initEyebrows);else initEyebrows();
})();
