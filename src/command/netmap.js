'use strict';
// HX NETWORK MAP 1.0 — draws the network map of Devices › Network discovery as SVG. The server sends a tree (every
// node names its parent) plus extra LLDP links; this file only lays it out and draws it. Gateways and subnets are at
// the top, switches below them, end devices in rows under the switch port or subnet they belong to. Text is set with
// textContent only (CSP: no inline script or style).
(()=>{
const NS='http://www.w3.org/2000/svg';
const W=128,H=74,V=104,R=15,COLS=6,GAP=40,NET_W=150;
const COLOR={agent:'#4ade80',monitored:'#7dd3fc',unmanaged:'#fbbf24',known:'#94a3b8',infra:'#67d9e7'};
const LEVEL={critical:'#f87171',warning:'#fbbf24'};
const GLYPH={router:'R',gateway:'R',switch:'S',printer:'P',ups:'U',other:'D',host:'',neighbor:'?'};
let svg=null,root=null,box={x:0,y:0,w:800,h:500},full=null,nodes=new Map(),pick=null,selected=null,pan=null;

function s(tag,attrs,parent){const e=document.createElementNS(NS,tag);for(const k in attrs)e.setAttribute(k,attrs[k]);if(parent)parent.append(e);return e;}
function short(t,n){t=String(t||'');return t.length>n?t.slice(0,n-1)+'…':t;}
function isLeaf(n){return !n.kids.length;}
function ipKey(a){const p=String(a||'').split('/')[0].split('.');return p.length===4?p.reduce((v,x)=>v*256+(+x||0),0):Infinity;}
const RANK={router:0,gateway:0,network:1,switch:2,neighbor:3};

// ---- layout: each subtree gets a width; leaves wrap into rows of COLS --------------------------------------------
function measure(n){
 const leaves=n.kids.filter(isLeaf),branches=n.kids.filter(k=>!isLeaf(k));
 let bw=0;for(const b of branches)bw+=measure(b);bw+=GAP/2*Math.max(0,branches.length-1);
 const cols=Math.min(COLS,leaves.length);n.cols=cols;n.leafW=cols*W;n.sep=leaves.length&&branches.length?GAP/2:0;
 n.content=n.leafW+n.sep+bw;n.w=Math.max(n.type==='network'?NET_W+20:W,n.content);
 n.leaves=leaves;n.branches=branches;return n.w;}
function place(n,x,y){
 n.x=x+n.w/2;n.y=y;
 let cx=x+(n.w-n.content)/2;n.leafX=cx;
 n.leaves.forEach((k,i)=>{k.x=cx+(i%n.cols)*W+W/2;k.y=y+V+Math.floor(i/n.cols)*H;});
 cx+=n.leafW+n.sep;
 for(const b of n.branches){place(b,cx,y+V);cx+=b.w+GAP/2;}}

function edge(g,p,c,extra,label){
 let d;
 if(extra){d=`M${p.x},${p.y}L${c.x},${c.y}`;}
 else if(isLeaf(c)&&p.leaves&&p.leaves.includes(c)){const trunk=p.leafX+6,mid=c.y-H/2+6;d=`M${p.x},${p.y+R}V${p.y+V-H/2+2}H${trunk}V${mid}H${c.x}V${c.y-R}`;}
 else{const mid=p.y+V/2;d=`M${p.x},${p.y+R}V${mid}H${c.x}V${c.y-R}`;}
 const e=s('path',{d,class:'nm-edge'+(extra?' nm-extra':''),fill:'none'},g);
 if(label&&!extra){const t=s('text',{x:c.x+4,y:c.y-R-4,class:'nm-port'},g);t.textContent=short(label,14);}
 return e;}

function drawNode(g,n){
 const grp=s('g',{class:'nm-node nm-'+n.type+(n.missing?' nm-missing':''),transform:`translate(${n.x},${n.y})`,tabindex:'0',role:'button'},g);
 grp.setAttribute('aria-label',n.label+(n.address&&n.address!==n.label?' '+n.address:''));
 const col=COLOR[n.status]||COLOR.infra;
 if(n.type==='network'){
  s('rect',{x:-NET_W/2,y:-R,width:NET_W,height:R*2,rx:R,class:'nm-net',stroke:col},grp);
  const t=s('text',{y:4,class:'nm-net-text'},grp);t.textContent=short(n.label,20);
  if(n.sub){const u=s('text',{y:R+13,class:'nm-sub'},grp);u.textContent=short(n.sub,24);}
 }else{
  if(LEVEL[n.level])s('circle',{r:R+4,class:'nm-ring',stroke:LEVEL[n.level]},grp);
  const shape=n.type==='switch'||n.type==='router'?s('rect',{x:-R,y:-R,width:R*2,height:R*2,rx:5},grp):s('circle',{r:R},grp);
  shape.setAttribute('class','nm-dot');shape.setAttribute('fill',col);
  const t=s('text',{y:4,class:'nm-glyph'},grp);t.textContent=n.agent?'A':(GLYPH[n.type]??'');
  const l=s('text',{y:R+13,class:'nm-label'},grp);l.textContent=short(n.label,17);
  if(n.address&&n.address!==n.label){const a=s('text',{y:R+25,class:'nm-sub'},grp);a.textContent=n.address;}
 }
 const go=()=>{select(n.id);if(pick)pick(n);};
 grp.addEventListener('click',e=>{e.stopPropagation();go();});
 grp.addEventListener('keydown',e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();go();}});
 n.el=grp;}

function draw(host,map,opts){
 pick=opts&&opts.onPick;nodes=new Map();
 for(const raw of map.nodes)nodes.set(raw.id,Object.assign({},raw,{kids:[]}));
 const roots=[];
 for(const n of nodes.values()){const p=n.parent&&nodes.get(n.parent);if(p)p.kids.push(n);else roots.push(n);}
 const order=(a,b)=>(RANK[a.type]??5)-(RANK[b.type]??5)||ipKey(a.address)-ipKey(b.address)||String(a.label).localeCompare(String(b.label));
 for(const n of nodes.values())n.kids.sort(order);
 roots.sort(order);
 host.replaceChildren();
 if(!roots.length){const p=document.createElement('p');p.className='muted nm-empty';p.textContent='Nothing to draw yet. Scan a discovery site or a network first.';host.append(p);svg=null;return;}
 // Roots side by side; a lone network under no gateway starts its own column.
 // Roots side by side, wrapping into rows so that a site with many subnets stays readable.
 for(const r of roots)measure(r);
 const rowW=Math.max(1800,...roots.map(r=>r.w));
 let x=0,y=0,maxX=0,maxY=0;
 const bottom=n=>Math.max(n.y,...n.kids.map(bottom));
 for(const r of roots){
  if(x&&x+r.w>rowW){x=0;y=maxY+V+40;}
  place(r,x,y);x+=r.w+GAP;maxX=Math.max(maxX,x);maxY=Math.max(maxY,bottom(r));}
 full={x:-GAP,y:-60,w:Math.max(maxX,300)+GAP,h:maxY+120};
 svg=s('svg',{class:'nm-svg',preserveAspectRatio:'xMidYMid meet'});host.append(svg);
 root=s('g',{},svg);
 const ge=s('g',{class:'nm-edges'},root),gn=s('g',{class:'nm-nodes'},root);
 for(const n of nodes.values()){const p=n.parent&&nodes.get(n.parent);if(p)edge(ge,p,n,false,n.port);}
 for(const l of map.links)if(l.extra){const a=nodes.get(l.a),b=nodes.get(l.b);if(a&&b){const e=edge(ge,a,b,true);const t=document.createElementNS(NS,'title');t.textContent='LLDP: '+a.label+' '+(l.port||'')+' ↔ '+b.label+' '+(l.uplink||'');e.append(t);}}
 for(const n of nodes.values())drawNode(gn,n);
 svg.addEventListener('click',()=>{select(null);if(pick)pick(null);});
 svg.addEventListener('wheel',e=>{e.preventDefault();const r=svg.getBoundingClientRect();zoom(e.deltaY<0?1.15:1/1.15,(e.clientX-r.left)/r.width,(e.clientY-r.top)/r.height);},{passive:false});
 svg.addEventListener('pointerdown',e=>{if(e.button!==0)return;pan={x:e.clientX,y:e.clientY,box:{...box},moved:false};});
 svg.addEventListener('pointermove',e=>{if(!pan)return;const r=svg.getBoundingClientRect(),k=box.w/r.width;
  if(Math.abs(e.clientX-pan.x)+Math.abs(e.clientY-pan.y)>3){pan.moved=true;svg.classList.add('nm-panning');}
  box.x=pan.box.x-(e.clientX-pan.x)*k;box.y=pan.box.y-(e.clientY-pan.y)*k;view();});
 const stop=()=>{if(pan&&pan.moved){svg.addEventListener('click',ev=>ev.stopPropagation(),{capture:true,once:true});}pan=null;svg.classList.remove('nm-panning');};
 svg.addEventListener('pointerup',stop);svg.addEventListener('pointerleave',()=>{pan=null;svg.classList.remove('nm-panning');});
 fit();
 // Start readable: when everything only fits very small, show the top left at a scale of 0.7; Fit shows it all.
 const r=svg.getBoundingClientRect();if(r.width&&box.w/r.width>1/0.7){const w=r.width/0.7,h=r.height/0.7;box={x:full.x,y:full.y,w,h};view();}
 if(selected&&nodes.has(selected))select(selected);else selected=null;
 if(opts&&opts.find)find(opts.find);}

function view(){if(svg)svg.setAttribute('viewBox',`${box.x} ${box.y} ${box.w} ${box.h}`);}
function fit(){if(!svg||!full)return;const r=svg.getBoundingClientRect(),aspect=r.width&&r.height?r.width/r.height:1.6;
 let w=full.w,h=full.h;if(w/h<aspect)w=h*aspect;else h=w/aspect;
 // Never zoom in past 1:1 on a small map.
 if(r.width&&w<r.width){h*=r.width/w;w=r.width;}
 box={x:full.x+(full.w-w)/2,y:full.y+(full.h-h)/2,w,h};view();}
function zoom(f,fx=0.5,fy=0.5){if(!svg)return;const w=box.w/f,h=box.h/f;box={x:box.x+(box.w-w)*fx,y:box.y+(box.h-h)*fy,w,h};view();}
function select(id){selected=id;for(const n of nodes.values())if(n.el)n.el.classList.toggle('nm-selected',n.id===id);}
function find(q){
 q=String(q||'').trim().toLowerCase();let first=null;
 for(const n of nodes.values()){if(!n.el)continue;const hit=!q||[n.label,n.name,n.address,n.mac,n.agent].some(v=>v&&String(v).toLowerCase().includes(q));
  n.el.classList.toggle('nm-dim',!hit);if(q&&hit&&!first&&n.type!=='network')first=n;}
 if(first&&svg){const w=Math.min(box.w,900),h=w*box.h/box.w;box={x:first.x-w/2,y:first.y-h/2,w,h};view();}}
window.HXMap={draw,fit,zoom,select,find,COLOR};
})();
