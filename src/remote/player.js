'use strict';
// HX REMOTE EXTRAS 1.0.0: plays a remote session recording (see session_record.py for the file format).
// The file streams in and plays while it downloads; moving forward only moves the clock, moving back starts again.
// HX SESSION RECORDINGS 1.0: the client portal serves this same player (body data-portal) for recordings shared with it.
const $=id=>document.getElementById(id);
const sid=new URLSearchParams(location.search).get('id')||'';
const portal=document.body.dataset.portal==='1',signIn=portal?'/portal/':'/auth/';
const MAGIC='HXREC1\n',decoder=new TextDecoder();
const canvas=$('screen'),ctx=canvas.getContext('2d',{alpha:false});
let meta=null,term=null,gen=0,chain=Promise.resolve(),position=0,total=0,finished=false;
const clock={base:0,t0:performance.now(),speed:1,paused:false,
 now(){return this.paused?this.base:this.base+(performance.now()-this.t0)*this.speed;},
 set(ms){this.base=ms;this.t0=performance.now();},
 rate(x){this.set(this.now());this.speed=x;},
 pause(){this.base=this.now();this.paused=true;},
 resume(){this.t0=performance.now();this.paused=false;}};
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
const fmt=ms=>{const s=Math.max(0,Math.floor(ms/1000)),h=Math.floor(s/3600),m=Math.floor(s%3600/60),x=String(s%60).padStart(2,'0');return h?`${h}:${String(m).padStart(2,'0')}:${x}`:`${m}:${x}`;};
const status=t=>{$('state').textContent=t;};
const overlay=t=>{$('overlay').textContent=t||'';};
function showTime(){$('time').textContent=fmt(position)+' / '+fmt(total);if(!$('seek').matches(':active'))$('seek').value=String(position);}

// Byte reader over a fetch stream: read(n) resolves with exactly n bytes, or null at the end.
function byteReader(stream){
 const r=stream.getReader();let parts=[],have=0,done=false;
 async function fill(n){while(have<n&&!done){const x=await r.read();if(x.done){done=true;break;}parts.push(x.value);have+=x.value.length;}}
 return {async read(n){await fill(n);if(have<n)return null;const out=new Uint8Array(n);let o=0;while(o<n){const p=parts[0],k=Math.min(p.length,n-o);out.set(p.subarray(0,k),o);o+=k;if(k===p.length)parts.shift();else parts[0]=p.subarray(k);}have-=n;return out;},
  async line(max){const bytes=[];for(let i=0;i<max;i++){const b=await this.read(1);if(!b)return null;if(b[0]===10)return decoder.decode(new Uint8Array(bytes));bytes.push(b[0]);}return null;},
  cancel(){try{r.cancel();}catch{}}};
}

function apply(type,body){
 if(meta.kind==='desktop'){
  if(type===1){let d;try{d=JSON.parse(decoder.decode(body));}catch{return;}chain=chain.then(()=>{if(canvas.width!==d.w||canvas.height!==d.h){canvas.width=d.w;canvas.height=d.h;ctx.fillStyle='#000';ctx.fillRect(0,0,d.w,d.h);}});}
  else if(type===2&&body.length>8){const v=new DataView(body.buffer,body.byteOffset,body.byteLength),x=v.getUint16(0),y=v.getUint16(2);const img=createImageBitmap(new Blob([body.subarray(8)],{type:'image/jpeg'}));chain=chain.then(()=>img).then(i=>{ctx.drawImage(i,x,y);i.close();}).catch(()=>{});}
  else if(type===4)overlay(decoder.decode(body));
 }else{
  if(type===65){try{const d=JSON.parse(decoder.decode(body));if(d.cols>=20&&d.rows>=5)term.resize(Math.min(400,d.cols),Math.min(160,d.rows));}catch{}}
  else if(type===64)term.write(body);
 }
}

async function play(from){
 const mine=++gen;position=0;finished=false;chain=Promise.resolve();overlay('');if(clock.paused)clock.resume();$('play').textContent='Pause';
 if(meta.kind==='desktop'){canvas.width=1;canvas.height=1;}else term.reset();
 clock.set(from||0);
 let res;
 try{res=await fetch('recordings/'+encodeURIComponent(sid),{credentials:'same-origin',cache:'no-store'});}catch{status('Recording unavailable');return;}
 if(res.status===401){window.top.location.href=signIn;return;}
 if(!res.ok){status(await res.text());overlay('This recording cannot be played.');return;}
 const rd=byteReader(res.body);
 try{
  const magic=await rd.read(MAGIC.length);if(!magic||decoder.decode(magic)!==MAGIC)throw Error('Not a HyperX session recording');
  if(!await rd.line(4096))throw Error('Damaged recording header');
  status(clock.paused?'Paused':'Playing');let count=0;
  while(mine===gen){
   const h=await rd.read(9);if(!h)break;
   const v=new DataView(h.buffer),ms=v.getUint32(0),type=h[4],n=v.getUint32(5);
   if(n>16*1024*1024)throw Error('Damaged recording');
   const body=n?await rd.read(n):new Uint8Array(0);if(!body)break;
   if(ms>total){total=ms;$('seek').max=String(total);}
   for(;;){
    if(mine!==gen){rd.cancel();return;}
    const now=clock.now();
    if(now>=ms)break;
    if(!clock.paused&&$('idle').checked&&ms-now>2000){clock.set(ms-250);continue;}
    await sleep(Math.max(5,Math.min(100,(ms-now)/clock.speed)));
   }
   apply(type,body);position=ms;showTime();
   if(++count%30===0)await chain;  // keep the picture close to the clock while fast-forwarding
  }
  await chain;if(mine!==gen)return;
  position=Math.max(position,total);showTime();status('Finished');finished=true;$('play').textContent='Play again';overlay(meta.truncated?'The recording stops here: it reached its size limit or the server could not write more.':'');
 }catch(e){if(mine===gen){status(e.message);overlay('Playback stopped: '+e.message);}}
}

$('play').onclick=()=>{if(finished){play(0);return;}if(clock.paused){clock.resume();$('play').textContent='Pause';status('Playing');}else{clock.pause();$('play').textContent='Play';status('Paused');}};
$('restart').onclick=()=>{play(0);};
$('speed').onchange=()=>clock.rate(Number($('speed').value)||1);
$('seek').onchange=()=>{const ms=Number($('seek').value);if(ms>=position)clock.set(ms);else play(ms);};
$('delete').onclick=async()=>{
 if(!confirm('Delete this recording now? This cannot be undone.'))return;
 const r=await fetch('recordings/'+encodeURIComponent(sid)+'/delete',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:'{}'});
 if(r.ok){gen++;status('Deleted');overlay('The recording was deleted.');for(const id of ['play','restart','seek','delete'])$(id).disabled=true;$('download').hidden=true;}else status(await r.text());
};
setInterval(()=>{if(!clock.paused&&gen&&position<total)showTime();},500);

(async()=>{
 if(!/^[0-9a-f]{16}$/.test(sid)){status('Invalid recording');overlay(portal?'Open recordings from the Recordings page of the portal.':'Open recordings from Security > Session recordings.');return;}
 try{
  const r=await fetch('recordings/'+sid+'/meta',{credentials:'same-origin',cache:'no-store'});
  if(r.status===401){window.top.location.href=signIn;return;}
  if(!r.ok)throw Error(await r.text());
  meta=await r.json();
 }catch(e){status('Recording unavailable');overlay(e.message);return;}
 const label=meta.kind==='desktop'?'Remote desktop':'Terminal';
 $('title').textContent=(meta.host||'Device')+' · '+label;document.title='HyperX RMM · '+$('title').textContent;
 $('meta').textContent=[meta.operator&&((portal?'Technician ':'Operator ')+meta.operator),meta.start&&new Date(meta.start*1000).toLocaleString(),meta.duration!=null&&('Length '+fmt(meta.duration*1000)),Math.round((meta.bytes||0)/1048576*10)/10+' MB',meta.open&&'Still recording'].filter(Boolean).join(' · ');
 total=(meta.duration||0)*1000;$('seek').max=String(total);
 const dl=$('download');dl.href='recordings/'+sid;dl.download=sid+'.hxrec';dl.hidden=false;$('delete').hidden=!!meta.open||meta.can_delete===false||!!meta.kept;
 if(meta.kind==='desktop')canvas.hidden=false;
 else{$('terminal').hidden=false;term=new Terminal({fontFamily:'Consolas, monospace',fontSize:14,scrollback:5000,disableStdin:true,theme:{background:'#080e15',foreground:'#d9e8f4'}});term.open($('terminal'));}
 for(const id of ['play','restart','seek'])$(id).disabled=false;
 play(0);
})();
