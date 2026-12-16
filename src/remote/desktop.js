'use strict';
// HX WINDOWS AGENT DESKTOP 2.5.0: browser viewer for the HyperX agent remote desktop stream.
// Agent -> browser: [type][payload]; 1 info JSON, 2 JPEG tile (x,y,w,h u16 BE + JPEG), 3 frame end (seq u32), 4 status text, 5 sessions JSON.
// Browser -> broker: small JSON messages validated by the broker before they reach the agent.
const $=id=>document.getElementById(id);
const host=new URLSearchParams(location.search).get('host')||'';
// HX OPS UX 3.0.0: compact toolbar when embedded in the Ops Remote access tab; pop-out windows keep the full header.
if(window.self!==window.top){document.documentElement.classList.add('hx-embed');const st=$('state'),stats=$('stats');if(st&&stats)stats.before(st);}
const canvas=$('screen'),ctx=canvas.getContext('2d',{alpha:false}),decoder=new TextDecoder();
const PRESETS={high:{q:80,f:15,s:100},balanced:{q:60,f:12,s:100},low:{q:40,f:8,s:60}};
// KeyboardEvent.code -> [Windows virtual-key, extended]
const VK={Backspace:[8],Tab:[9],Enter:[13],NumpadEnter:[13,1],ShiftLeft:[0xA0],ShiftRight:[0xA1],ControlLeft:[0xA2],ControlRight:[0xA3,1],AltLeft:[0xA4],AltRight:[0xA5,1],Pause:[0x13],CapsLock:[0x14],Escape:[0x1B],Space:[0x20],PageUp:[0x21,1],PageDown:[0x22,1],End:[0x23,1],Home:[0x24,1],ArrowLeft:[0x25,1],ArrowUp:[0x26,1],ArrowRight:[0x27,1],ArrowDown:[0x28,1],PrintScreen:[0x2C,1],Insert:[0x2D,1],Delete:[0x2E,1],MetaLeft:[0x5B,1],MetaRight:[0x5C,1],OSLeft:[0x5B,1],OSRight:[0x5C,1],ContextMenu:[0x5D,1],NumpadMultiply:[0x6A],NumpadAdd:[0x6B],NumpadSubtract:[0x6D],NumpadDecimal:[0x6E],NumpadDivide:[0x6F,1],NumLock:[0x90,1],ScrollLock:[0x91],Semicolon:[0xBA],Equal:[0xBB],Comma:[0xBC],Minus:[0xBD],Period:[0xBE],Slash:[0xBF],Backquote:[0xC0],BracketLeft:[0xDB],Backslash:[0xDC],BracketRight:[0xDD],Quote:[0xDE],IntlBackslash:[0xE2],IntlRo:[0xC1],IntlYen:[0xDC]};
for(let i=0;i<26;i++)VK['Key'+String.fromCharCode(65+i)]=[65+i];
for(let i=0;i<10;i++){VK['Digit'+i]=[48+i];VK['Numpad'+i]=[0x60+i];}
for(let i=1;i<=24;i++)VK['F'+i]=[0x6F+i];

let ws=null,info=null,chain=Promise.resolve(),buttons=0,pending=null,moveQueued=false,wheelY=0,wheelX=0,lastPos=[0,0],down=new Map(),bytes=0,frames=0,statTimer=null,closing=false;
const status=t=>{$('state').textContent=t;};
const overlay=t=>{$('overlay').hidden=!t;if(t)$('overlay').textContent=t;};
const open=()=>ws&&ws.readyState===WebSocket.OPEN;
const send=o=>{if(open())ws.send(JSON.stringify(o));};
const viewOnly=()=>$('viewonly').checked;

async function api(path){const r=await fetch(path,{credentials:'same-origin',cache:'no-store'});if(r.status===401){window.top.location.href='/auth/';throw Error('Session expired');}if(!r.ok)throw Error(await r.text());return r.json();}
function controls(on){for(const id of ['cad','win','taskmgr','clip','type','monitor','quality','session','refresh'])$(id).disabled=!on;for(const b of $('monmap').querySelectorAll('button'))b.disabled=!on;$('disconnect').disabled=!on;$('connect').disabled=on;if(window.hxXfer)hxXfer.controls(on);}
// HX REMOTE EXTRAS 1.0.0: the screen you picked for this device is remembered in this browser and used on the next connect.
const MON_KEY='hx-rd-monitor:'+host;
function savedMonitor(){try{const v=Number(localStorage.getItem(MON_KEY));return Number.isInteger(v)&&(v>=0&&v<=15||v===255)?v:0;}catch{return 0;}}
function saveMonitor(v){try{if(v)localStorage.setItem(MON_KEY,String(v));else localStorage.removeItem(MON_KEY);}catch{}}
function config(){const p=PRESETS[$('quality').value]||PRESETS.balanced;send({t:'cfg',q:p.q,f:p.f,m:info?Number($('monitor').value):savedMonitor(),s:p.s});}
function pickMonitor(v){$('monitor').value=String(v);saveMonitor(v);config();canvas.focus({preventScroll:true});}
// A small map of the monitors as Windows arranges them; click one to show it, or the frame around them for all.
function monitorMap(d){
 const box=$('monmap'),mons=d.monitors||[];box.replaceChildren();box.hidden=mons.length<2;if(mons.length<2)return;
 const x0=Math.min(...mons.map(m=>m.x)),y0=Math.min(...mons.map(m=>m.y)),x1=Math.max(...mons.map(m=>m.x+m.w)),y1=Math.max(...mons.map(m=>m.y+m.h));
 const k=24/Math.max(1,y1-y0),W=Math.max(24,Math.round((x1-x0)*k));box.style.width=(W+6)+'px';
 const all=document.createElement('button');all.type='button';all.className='mm-all'+(d.monitor===255?' on':'');all.title='All monitors';all.setAttribute('aria-label','All monitors');all.onclick=()=>pickMonitor(255);box.append(all);
 mons.forEach((m,i)=>{const b=document.createElement('button');b.type='button';const sel=d.monitor===i+1||(d.monitor===0&&i===d.primary);b.className='mm'+(sel?' on':'');b.textContent=String(i+1);
  Object.assign(b.style,{left:(3+Math.round((m.x-x0)*k))+'px',top:(3+Math.round((m.y-y0)*k))+'px',width:Math.max(8,Math.round(m.w*k)-2)+'px',height:Math.max(8,Math.round(m.h*k)-2)+'px'});
  b.title='Monitor '+(i+1)+' · '+m.w+'×'+m.h+(i===d.primary?' · primary':'');b.setAttribute('aria-label',b.title);b.setAttribute('aria-pressed',String(sel));b.onclick=e=>{e.stopPropagation();pickMonitor(i+1);};box.append(b);});
}
// Notice from the broker: recording and consent for this session.
function notice(d){const el=$('recnote');el.hidden=!d.recording;if(d.consent)overlay('Waiting for the person signed in on '+host+' to allow the session'+(d.timeout?' (up to '+d.timeout+' s)':'')+'…');}

function layout(){
 if(!info)return;const stage=$('stage');const fit=$('fit').checked;stage.classList.toggle('actual',!fit);
 if(fit){const k=Math.min(stage.clientWidth/canvas.width,stage.clientHeight/canvas.height);canvas.style.width=Math.max(1,Math.floor(canvas.width*k))+'px';canvas.style.height=Math.max(1,Math.floor(canvas.height*k))+'px';}
 else{canvas.style.width=canvas.width+'px';canvas.style.height=canvas.height+'px';}
}
function applyInfo(d){
 info=d;if(canvas.width!==d.w||canvas.height!==d.h){canvas.width=d.w;canvas.height=d.h;ctx.fillStyle='#000';ctx.fillRect(0,0,d.w,d.h);}
 const sel=$('monitor'),opts=[['0','Primary']];(d.monitors||[]).forEach((m,i)=>opts.push([String(i+1),'Monitor '+(i+1)+' · '+m.w+'×'+m.h]));if((d.monitors||[]).length>1)opts.push(['255','All monitors']);
 const want=String(d.monitor);sel.replaceChildren(...opts.map(([v,t])=>{const o=document.createElement('option');o.value=v;o.textContent=t;return o;}));sel.value=opts.some(o=>o[0]===want)?want:'0';monitorMap(d);
 const desk=d.desktop==='Default'?'':d.desktop==='Winlogon'?' · sign-in / UAC secure desktop':d.desktop?' · '+d.desktop+' desktop':'';
 status('Connected · session '+d.session+desk+' · '+d.sw+'×'+d.sh+(d.scale<100?' scaled '+d.scale+'%':''));overlay('');layout();
}
function applySessions(d){
 const ok=n=>n>0&&n<65536,auto=ok(d.auto)?d.auto:d.console;
 // Automatic shows the console, or the signed-in Remote Desktop session while the console is at the sign-in screen.
 const sel=$('session'),opts=[['0','Automatic'+(ok(auto)?' (session '+auto+(auto===d.console?', console':', Remote Desktop')+')':'')]];
 for(const s of d.sessions||[])opts.push([String(s.id),'Session '+s.id+' · '+(s.station||'?')+(s.user?' · '+s.user:' · no user')+(s.id===d.console?' · console':'')+(s.state==='active'?'':' · '+s.state)]);
 sel.replaceChildren(...opts.map(([v,t])=>{const o=document.createElement('option');o.value=v;o.textContent=t;return o;}));sel.value=String(d.selected||0);
}
function onMessage(e){
 if(!(e.data instanceof ArrayBuffer)||!e.data.byteLength)return;
 const b=new Uint8Array(e.data),t=b[0];bytes+=b.length;
 if(t===1){let d;try{d=JSON.parse(decoder.decode(b.subarray(1)));}catch{return;}chain=chain.then(()=>applyInfo(d));}
 else if(t===2&&b.length>9){
  const v=new DataView(e.data),x=v.getUint16(1),y=v.getUint16(3);
  const decoded=createImageBitmap(new Blob([b.subarray(9)],{type:'image/jpeg'}));
  chain=chain.then(()=>decoded).then(img=>{ctx.drawImage(img,x,y);img.close();}).catch(()=>{});
 }
 else if(t===3&&b.length===5){const s=new DataView(e.data).getUint32(1);chain=chain.then(()=>{frames++;send({t:'a',s});});}
 else if(t===4){const text=decoder.decode(b.subarray(1));status(text);if(!info)overlay(text);}
 else if(t===5){try{applySessions(JSON.parse(decoder.decode(b.subarray(1))));}catch{}}
 else if(t===17){try{notice(JSON.parse(decoder.decode(b.subarray(1))));}catch{}}
 else if((t>=6&&t<=8||t===16)&&window.hxXfer)hxXfer.message(t,b);
}

function point(e){const r=canvas.getBoundingClientRect();const x=Math.round((e.clientX-r.left)*canvas.width/r.width),y=Math.round((e.clientY-r.top)*canvas.height/r.height);return [Math.min(Math.max(x,0),canvas.width-1),Math.min(Math.max(y,0),canvas.height-1)];}
function mouse(e){if(viewOnly()||!info)return false;lastPos=point(e);return true;}
canvas.addEventListener('pointermove',e=>{if(!mouse(e))return;pending=lastPos;if(!moveQueued){moveQueued=true;requestAnimationFrame(()=>{moveQueued=false;if(pending){send({t:'m',x:pending[0],y:pending[1],b:buttons});pending=null;}});}});
canvas.addEventListener('pointerdown',e=>{canvas.focus({preventScroll:true});if(!mouse(e))return;e.preventDefault();try{canvas.setPointerCapture(e.pointerId);}catch{}buttons=e.buttons&31;pending=null;send({t:'m',x:lastPos[0],y:lastPos[1],b:buttons});});
canvas.addEventListener('pointerup',e=>{if(!mouse(e))return;e.preventDefault();buttons=e.buttons&31;pending=null;send({t:'m',x:lastPos[0],y:lastPos[1],b:buttons});});
canvas.addEventListener('contextmenu',e=>e.preventDefault());
canvas.addEventListener('wheel',e=>{if(!mouse(e))return;e.preventDefault();const unit=e.deltaMode===1?40:e.deltaMode===2?800:1;wheelY+=-e.deltaY*unit*1.2;wheelX+=e.deltaX*unit*1.2;const dy=Math.max(-2400,Math.min(2400,Math.trunc(wheelY))),dx=Math.max(-2400,Math.min(2400,Math.trunc(wheelX)));if(!dy&&!dx)return;wheelY-=dy;wheelX-=dx;send({t:'w',x:lastPos[0],y:lastPos[1],dy,dx});},{passive:false});
// HX WINDOWS AGENT FILES 2.6.0: a Ctrl+V waits until the local clipboard has reached the remote machine.
let keyChain=null;
function key(code,pressed){const k=VK[code];if(!k)return false;const o={t:'k',c:k[0],d:pressed,e:!!k[1]};if(keyChain)keyChain=keyChain.then(()=>send(o));else send(o);return true;}
canvas.addEventListener('keydown',e=>{if(viewOnly()||!info)return;if(VK[e.code]){e.preventDefault();if(e.code==='KeyV'&&e.ctrlKey&&!e.altKey&&!e.repeat&&window.hxXfer){const p=hxXfer.beforePaste();if(p)keyChain=(keyChain||Promise.resolve()).then(()=>p);}down.set(e.code,true);key(e.code,true);}});
canvas.addEventListener('keyup',e=>{if(viewOnly()||!info)return;if(VK[e.code]){e.preventDefault();down.delete(e.code);key(e.code,false);}});
function releaseAll(){for(const code of down.keys())key(code,false);down.clear();if(buttons){buttons=0;send({t:'m',x:lastPos[0],y:lastPos[1],b:0});}}
canvas.addEventListener('blur',releaseAll);window.addEventListener('blur',releaseAll);
function combo(...codes){if(viewOnly())return;for(const c of codes)key(c,true);for(const c of codes.slice().reverse())key(c,false);canvas.focus({preventScroll:true});}
function typeText(text){if(viewOnly()||!text)return;const chars=Array.from(text.replace(/\r\n?/g,'\n'));for(let i=0;i<chars.length;i+=2000)send({t:'u',s:chars.slice(i,i+2000).join('')});canvas.focus({preventScroll:true});}

$('cad').onclick=()=>{if(!viewOnly())send({t:'cad'});};
$('win').onclick=()=>combo('MetaLeft');
$('taskmgr').onclick=()=>combo('ControlLeft','ShiftLeft','Escape');
$('clip').onclick=async()=>{try{typeText(await navigator.clipboard.readText());}catch{status('Clipboard blocked by the browser; use Type text…');}};
$('type').onclick=()=>{$('typetext').value='';$('typebox').showModal();};
$('typebox').addEventListener('close',()=>{if($('typebox').returnValue==='send')typeText($('typetext').value);});
$('monitor').onchange=()=>pickMonitor(Number($('monitor').value));$('quality').onchange=config;
$('session').onchange=()=>send({t:'s',id:Number($('session').value)});
$('refresh').onclick=()=>send({t:'r'});
$('fit').onchange=layout;
$('viewonly').onchange=()=>{releaseAll();canvas.style.cursor=viewOnly()?'default':'crosshair';};
$('full').onclick=async()=>{try{if(document.fullscreenElement){await document.exitFullscreen();return;}await $('stage').requestFullscreen();if(navigator.keyboard&&navigator.keyboard.lock)await navigator.keyboard.lock().catch(()=>{});canvas.focus();}catch{status('Full screen not available here; use Pop out');}};
document.addEventListener('fullscreenchange',()=>{if(!document.fullscreenElement&&navigator.keyboard&&navigator.keyboard.unlock)navigator.keyboard.unlock();layout();});
new ResizeObserver(layout).observe($('stage'));

function disconnect(){closing=true;releaseAll();if(ws){ws.close();ws=null;}clearInterval(statTimer);controls(false);status('Disconnected');}
function connect(){
 if(ws)return;closing=false;info=null;chain=Promise.resolve();overlay('Starting the remote desktop on '+host+'… this can take up to a minute.');status('Connecting…');controls(true);$('connect').disabled=true;
 const conn=new WebSocket('wss://'+location.host+location.pathname.replace(/[^/]*$/,'')+'desktop/ws?host='+encodeURIComponent(host));
 ws=conn;conn.binaryType='arraybuffer';
 conn.onopen=()=>{config();bytes=0;frames=0;clearInterval(statTimer);statTimer=setInterval(()=>{$('stats').textContent=frames+' fps · '+Math.round(bytes*8/1000)+' kbit/s';bytes=0;frames=0;},1000);};
 conn.onmessage=e=>{if(ws===conn)onMessage(e);};
 conn.onclose=e=>{if(ws!==conn&&!closing)return;ws=null;clearInterval(statTimer);$('stats').textContent='';controls(false);releaseAll();if(!closing){status(e.code===1008?'Session closed: invalid input':'Session ended');overlay(info?'':'Remote desktop unavailable. Check the status above, then Connect again.');}};
 conn.onerror=()=>status('Connection refused or unavailable (only one desktop session per device)');
}
$('connect').onclick=connect;$('disconnect').onclick=disconnect;window.addEventListener('pagehide',disconnect);

(async()=>{
 controls(false);$('connect').disabled=true;
 if(!/^[A-Z0-9][A-Z0-9-]{0,62}$/.test(host)){status('Invalid device');overlay('Invalid device');return;}
 $('host').textContent=host+' · Remote desktop';
 try{const r=await api('status?host='+encodeURIComponent(host));if(!r.authenticated){window.top.location.href='/auth/';return;}
  if(r.desktop!==true){status('Remote desktop not available');overlay('Remote desktop needs the HyperX agent online on '+host+' and the desktop policy enabled on the RMM server.');$('connect').disabled=false;return;}
  connect();
 }catch{status('Remote broker unavailable');overlay('Remote broker unavailable');$('connect').disabled=false;}
})();
