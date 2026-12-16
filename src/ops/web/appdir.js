// HyperX RMM 1.0 Application directory: the page (grouped cards with product logos) and its editor.
// The list is kept on the server (hxappdir, saved through the Integrations API of hxcommand); the dashboard snapshot
// carries a copy for the first paint. Icons come from /hx-icons.js (Simple Icons, CC0), loaded when the page opens.
// Everything is built with DOM nodes and textContent, never from HTML strings.
// icon: a library slug, 'initials' (no logo, chosen by hand) or '' (automatic: the logo whose name is in the name or address).
(()=>{'use strict';
const page=document.getElementById('launch');if(!page)return;
const $=id=>document.getElementById(id);
const API='/updates/command/integrations/api/';
const NS='http://www.w3.org/2000/svg';
function el(tag,attrs,...kids){const e=document.createElement(tag);for(const[k,v]of Object.entries(attrs||{})){if(v==null||v===false)continue;if(k==='class')e.className=v;else if(k==='text')e.textContent=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else e.setAttribute(k,v===true?'':v);}for(const k of kids)if(k!=null&&k!==false)e.append(k);return e;}
function btn(text,fn,cls,attrs){return el('button',Object.assign({type:'button',class:'button '+(cls||''),text,onclick:fn},attrs||{}));}

let snap=[],own=null,editing=false,rows=[],dirty=false,icons=null,iconsLoading=null,picker=null;
const msg=el('p',{class:'ad-msg',role:'status'});page.insertBefore(msg,$('links'));
function say(text,bad){msg.textContent=text||'';msg.classList.toggle('ad-bad',!!bad);}

// ------------------------------------------------------------------ server and icon library
async function api(path,body){const opt={credentials:'same-origin',cache:'no-store',headers:{'X-HX-Integrations':'1'}};
 if(body!==undefined){opt.method='POST';opt.headers['Content-Type']='application/json';opt.body=JSON.stringify(body);}
 const r=await fetch(API+path,opt);let d={};try{d=await r.json();}catch{}
 if(r.status===401){location.replace('/auth/');throw Error('Signed out');}
 if(!r.ok)throw Error(d.error||(r.status===403?'Refused: edit the directory from an administrator workstation.':'Request failed ('+r.status+')'));return d;}
function loadIcons(){if(icons)return Promise.resolve(icons);
 if(!iconsLoading)iconsLoading=new Promise(res=>{const s=document.createElement('script');s.src='/hx-icons.js?v=1.0.0';
  s.onload=()=>{icons=new Map(((window.HX_ICONS||{}).icons||[]).map(x=>[x.s,x]));res(icons);};s.onerror=()=>{iconsLoading=null;res(null);};document.head.append(s);});
 return iconsLoading;}
function luminance(hex){const n=parseInt(hex,16);return [n>>16&255,n>>8&255,n&255].map(v=>{v/=255;return v<=.03928?v/12.92:((v+.055)/1.055)**2.4;}).reduce((a,v,i)=>a+v*[.2126,.7152,.0722][i],0);}
function svgOf(ic){const s=document.createElementNS(NS,'svg');s.setAttribute('viewBox',ic.v||'0 0 24 24');if(ic.v)s.setAttribute('class','ad-wide');s.setAttribute('aria-hidden','true');const p=document.createElementNS(NS,'path');p.setAttribute('d',ic.p);p.setAttribute('fill','currentColor');s.append(p);return s;}
function initials(n){const w=String(n||'').trim().split(/[\s._-]+/).filter(Boolean);if(!w.length)return '?';return ((w[0][0]||'')+(w[1]?w[1][0]:(w[0][1]||''))).toUpperCase();}
function hue(n){let h=0;for(const c of String(n||''))h=(h*31+c.charCodeAt(0))%360;return String(h);}
function tile(link,cls){const t=el('span',{class:'ad-tile'+(cls?' '+cls:'')});const ic=link.icon&&icons&&icons.get(link.icon);
 // Very dark brand colours (GitHub, MikroTik ...) would vanish on the dark theme: those draw in the text colour.
 if(ic){t.append(svgOf(ic));t.style.color=luminance(ic.h)<.035?'#e6f1f8':'#'+ic.h;}
 else{t.classList.add('ad-initials');t.textContent=initials(link.name);t.style.setProperty('--ad-hue',hue(link.name));}
 return t;}
function norm(s){return String(s||'').toLowerCase().replace(/[^a-z0-9]/g,'');}
// The library icon whose name appears in the application's name or host name (the longest match wins).
function guess(r){if(!icons)return '';const n=norm(r.name);let host='';try{host=new URL(checkHref(r.href)[0]).hostname;}catch{}
 const parts=host.split('.').map(norm).filter(Boolean);let best='',len=0;
 for(const [slug,x] of icons)for(const k of new Set([slug,norm(x.t)])){if(k.length<3||k.length<=len)continue;if(n.includes(k)||parts.some(p=>p.includes(k))){best=slug;len=k.length;}}
 return best;}

// Any ordinary web address: http or https, host, optional port, path, query string and fragment. Same rules as the server.
function checkHref(v){v=String(v||'').trim();if(!v)return [null,'Enter the address, for example https://app.example.com'];
 if(/[\s\\]/.test(v))return [null,'The address cannot contain spaces'];
 if(!/^[a-z][a-z0-9+.-]*:\/\//i.test(v)){if(/^[A-Za-z0-9.-]+(:\d+)?(\/|\?|#|$)/.test(v))v='https://'+v;else return [null,'Start the address with http:// or https://'];}
 let u;try{u=new URL(v);}catch{return [null,'This is not a valid address'];}
 if(u.protocol!=='http:'&&u.protocol!=='https:')return [null,'Only http:// and https:// addresses can be added'];
 if(u.username||u.password)return [null,'Leave the user name and password out of the address'];
 return [v,null];}

// ------------------------------------------------------------------ the page
function current(){return own?own.links:snap;}
function render(list){if(Array.isArray(list))snap=list;if(!editing)draw();}
function draw(){const q=$('link-search').value.trim().toLowerCase(),groups=new Map(),all=current();
 for(const x of all){if(q&&!`${x.name} ${x.group} ${x.description} ${x.href}`.toLowerCase().includes(q))continue;
  let u;try{u=new URL(x.href);}catch{continue;}if(!['http:','https:'].includes(u.protocol)||u.username||u.password)continue;
  const g=x.group||'Applications';if(!groups.has(g))groups.set(g,[]);groups.get(g).push([x,u]);}
 const out=[];
 for(const [g,items] of groups)out.push(el('section',{class:'ad-group'},el('div',{class:'sectionhead'},el('h2',{text:g}),el('span',{text:items.length+(items.length===1?' application':' applications')})),
  el('div',{class:'ad-grid'},...items.map(([x,u])=>el('a',{class:'card ad-card',href:x.href,target:'_blank',rel:'noopener noreferrer',title:x.href},tile(x.icon?x:Object.assign({},x,{icon:guess(x)})),
   el('span',{class:'ad-text'},el('span',{class:'ad-name',text:x.name}),x.description?el('span',{class:'ad-desc',text:x.description}):null,el('span',{class:'ad-host',text:u.host})))))));
 if(!out.length)out.push(all.length?el('p',{class:'muted',text:`No application matches “${q}”.`}):
  el('div',{class:'panel ad-empty'},el('h2',{text:'No applications yet'}),el('p',{text:'Add the web pages you open most, such as Proxmox, your NAS, Portainer or Home Assistant. Each one gets its logo from the built-in library, or its initials.'}),btn('Add applications',edit)));
 $('links').replaceChildren(...out);}
async function refresh(){const [d]=await Promise.all([api('apps').catch(()=>null),loadIcons()]);if(d)own=d;if(!editing)draw();}

// ------------------------------------------------------------------ the editor
async function edit(){say('');await loadIcons();
 if(!own){try{own=await api('apps');}catch(e){say(e.message,true);return;}}
 rows=own.links.map(x=>Object.assign({},x,{auto:!x.icon}));if(!rows.length)rows.push(blank());dirty=false;editing=true;drawEditor();}
function blank(){return {name:'',href:'',group:rows.length?rows[rows.length-1].group:'Applications',description:'',icon:'',auto:true};}
function close(){editing=false;rows=[];$('ad-editor').hidden=true;$('ad-editor').replaceChildren();$('links').hidden=false;$('ad-edit').hidden=false;draw();}
function field(label,value,attrs,on){const i=el('input',Object.assign({value:value||'',spellcheck:'false',autocomplete:'off'},attrs));i.addEventListener('input',()=>{dirty=true;on(i.value);});return el('label',{class:'ad-field'},el('span',{text:label}),i);}
function rowEl(r,i){const icon=el('button',{type:'button',class:'ad-iconbtn',title:'Choose an icon','aria-label':'Icon for '+(r.name||'this application')},tile(r,'ad-small'));
 const err=el('div',{class:'ad-err',role:'alert'});
 function retile(){icon.replaceChildren(tile(r,'ad-small'));}
 function suggest(){if(!r.auto)return;r.icon=guess(r);retile();}
 icon.addEventListener('click',()=>pick(r,()=>{retile();dirty=true;}));
 const href=field('Address',r.href,{type:'url',placeholder:'https://app.example.com:8443/',maxlength:'500',inputmode:'url'},v=>{r.href=v;suggest();err.textContent='';});
 href.querySelector('input').addEventListener('blur',()=>{if(r.href.trim())err.textContent=checkHref(r.href)[1]||'';});
 const li=el('li',{class:'ad-row'},icon,
  el('div',{class:'ad-fields'},
   field('Name',r.name,{placeholder:'Proxmox VE',maxlength:'80'},v=>{r.name=v;suggest();}),href,
   field('Group',r.group,{placeholder:'Applications',maxlength:'60',list:'ad-groups'},v=>{r.group=v;}),
   field('Description',r.description,{placeholder:'Optional',maxlength:'160'},v=>{r.description=v;})),
  el('div',{class:'ad-rowtools'},
   btn('↑',()=>move(i,-1),'secondary ad-mini',{title:'Move up','aria-label':'Move up',disabled:i===0||null}),
   btn('↓',()=>move(i,1),'secondary ad-mini',{title:'Move down','aria-label':'Move down',disabled:i===rows.length-1||null}),
   btn('Remove',()=>{rows.splice(i,1);dirty=true;drawEditor();},'secondary ad-mini ad-danger')),err);
 r._err=err;if(r.auto)suggest();return li;}
function move(i,d){const j=i+d;if(j<0||j>=rows.length)return;[rows[i],rows[j]]=[rows[j],rows[i]];dirty=true;drawEditor();const b=$('ad-editor').querySelectorAll('.ad-row')[j];b?.querySelector(d<0?'[aria-label="Move up"]':'[aria-label="Move down"]')?.focus();}
function drawEditor(){const ed=$('ad-editor');ed.hidden=false;$('links').hidden=true;$('ad-edit').hidden=true;
 const groups=[...new Set(rows.map(r=>r.group.trim()).filter(Boolean))];
 let armed=false;const cancel=btn('Cancel',()=>{if(dirty&&!armed){armed=true;cancel.textContent='Discard changes?';setTimeout(()=>{armed=false;cancel.textContent='Cancel';},5000);return;}close();},'secondary');
 const save=btn('Save directory',()=>store(save));
 ed.replaceChildren(
  el('div',{class:'ad-edhead'},el('div',{},el('h2',{text:'Edit the directory'}),el('p',{class:'muted',text:'Any web address works: a host name or IP address, a port, a path and a query string, over http or https. The logo is chosen from the name or address; click it to pick another one. Applications with the same group are shown together, in this order.'})),el('div',{class:'ad-actions'},cancel,save)),
  el('datalist',{id:'ad-groups'},...groups.map(g=>el('option',{value:g}))),
  el('ol',{class:'ad-rows'},...rows.map(rowEl)),
  el('div',{class:'ad-actions ad-foot'},btn('Add an application',()=>{rows.push(blank());dirty=true;drawEditor();const all=ed.querySelectorAll('.ad-row input');all[all.length-4]?.focus();},'secondary'),el('span',{class:'muted',text:rows.length+' of 300'})));}
async function store(b){let bad=null;const out=[];
 rows.forEach(r=>{r._err.textContent='';const name=r.name.trim(),[href,e]=checkHref(r.href);
  if(!name&&!r.href.trim())return; // an empty row is left out
  const problem=!name?'Enter a name':e;if(problem){r._err.textContent=problem;bad=bad||r._err;return;}
  out.push({name,href,group:r.group.trim()||'Applications',description:r.description.trim(),icon:r.auto?'':r.icon});});
 if(bad){bad.closest('.ad-row').scrollIntoView({block:'center',behavior:'smooth'});say('Fix the marked applications, then save again.',true);return;}
 b.disabled=true;b.textContent='Saving…';
 try{own=await api('apps/save',{links:out});dirty=false;close();say(`Saved: ${own.links.length} application${own.links.length===1?'':'s'}.`);}
 catch(e){say(e.message,true);b.disabled=false;b.textContent='Save directory';}}

// ------------------------------------------------------------------ icon picker
function pick(r,done){if(!icons){say('The icon library could not be loaded.',true);return;}
 if(!picker){const search=el('input',{type:'search',placeholder:'Search 120+ logos…','aria-label':'Search logos',class:'ad-psearch'});
  const cats=el('select',{'aria-label':'Category',class:'ad-pcat'},el('option',{value:'',text:'All categories'}),...[...new Set([...icons.values()].map(x=>x.c))].map(c=>el('option',{value:c,text:c})));
  const grid=el('div',{class:'ad-pgrid',role:'listbox','aria-label':'Logos'});
  const dlg=el('dialog',{class:'ad-picker','aria-label':'Choose an icon'},el('div',{class:'ad-phead'},el('h2',{text:'Choose an icon'}),btn('Close',()=>dlg.close(),'secondary ad-mini')),el('div',{class:'ad-ptools'},search,cats),grid,
   el('p',{class:'muted ad-pnote',text:'Logos from Simple Icons (CC0). They are trademarks of their owners and are shown only next to a link to that product.'}));
  function fill(){const q=norm(search.value),c=cats.value;grid.replaceChildren(el('button',{type:'button',class:'ad-pitem'+(picker.r.auto?' ad-on':''),role:'option',title:'The logo whose name is in the name or address',onclick:()=>choose('')},el('span',{class:'ad-tile ad-auto',text:'Auto'}),el('span',{text:'Automatic'})),
   el('button',{type:'button',class:'ad-pitem'+(!picker.r.auto&&picker.r.icon==='initials'?' ad-on':''),role:'option',onclick:()=>choose('initials')},el('span',{class:'ad-tile ad-initials',text:initials(picker.r.name)}),el('span',{text:'Initials'})),
   ...[...icons.values()].filter(x=>(!c||x.c===c)&&(!q||norm(x.t).includes(q)||x.s.includes(q))).map(x=>el('button',{type:'button',class:'ad-pitem'+(!picker.r.auto&&picker.r.icon===x.s?' ad-on':''),role:'option',title:x.t,onclick:()=>choose(x.s)},tile({icon:x.s,name:x.t}),el('span',{text:x.t}))));}
  function choose(slug){picker.r.auto=!slug;picker.r.icon=slug||guess(picker.r);dlg.close();picker.done();}
  search.addEventListener('input',fill);cats.addEventListener('change',fill);document.body.append(dlg);picker={dlg,search,fill};}
 picker.r=r;picker.done=done;picker.search.value='';picker.fill();picker.dlg.showModal();picker.search.focus();}

$('ad-edit').addEventListener('click',edit);
function route(){if(location.hash==='#launch')refresh();}
window.addEventListener('hashchange',route);route();
window.hxAppDir={render};
})();
