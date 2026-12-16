'use strict';/* HX SECRETS VAULT 1.0.0: Script Library > Secrets. Names and descriptions only: a value is sent once, encrypted on
 * the server, and never comes back. Administrators only (the tab is hidden from Read-only users, the server refuses them). */
(()=>{
const $=id=>document.getElementById(id);
const API='scripts/api/vault';
let list=[],status=null,cur=null;
const el=(tag,props={},...kids)=>{const e=document.createElement(tag);for(const [k,v] of Object.entries(props)){if(k==='class')e.className=v;else if(k==='text')e.textContent=v;else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else if(v!==false&&v!=null)e.setAttribute(k,v===true?'':v);}e.append(...kids.filter(x=>x!=null));return e;};
const when=t=>t?new Date(t*1000).toLocaleString(undefined,{year:'numeric',month:'short',day:'2-digit',hour:'2-digit',minute:'2-digit'}):'never';
function msg(t,bad){const m=$('msg');m.textContent=t||'';m.className=bad?'bad':'';if(t&&!bad)setTimeout(()=>{if(m.textContent===t)m.textContent='';},5000);}
async function call(path,body){
 const r=await fetch(path,body===undefined?{cache:'no-store',credentials:'same-origin'}:{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
 if(r.status===401){window.top.location.href='/auth/';throw Error('Signed out');}
 let d={};try{d=await r.json();}catch{}
 if(!r.ok)throw Error(d.error||('Request failed ('+r.status+')'));
 return d;}
async function load(){
 try{const d=await call(API);list=d.secrets;status=d.status;}catch(e){msg(e.message,true);return;}
 const p=$('v-problem');p.hidden=!status.problem;p.textContent=status.problem||'';
 render();if(cur&&!list.some(s=>s.name===cur))fresh();else if(cur)pick(cur);}
function render(){
 const q=$('v-search').value.trim().toLowerCase(),ul=$('v-list');ul.replaceChildren();
 for(const s of list.filter(s=>!q||(s.name+' '+s.description).toLowerCase().includes(q)))
  ul.append(el('li',{class:cur===s.name?'on':'',onclick:()=>pick(s.name)},el('span',{class:'badge vault',text:'key'}),el('span',{class:'grow'},el('b',{text:s.name}),el('small',{text:s.description||(s.uses?`Used ${s.uses} time${s.uses===1?'':'s'}, last ${when(s.last_used)}`:'Not used yet')}))));
 $('v-empty').hidden=list.length>0;}
function usage(name){
 const n=name||'NAME';
 $('v-use').textContent=`In a script: $HX_SECRET_${n} (Bash) or $env:HX_SECRET_${n} (PowerShell). Only the secrets a script mentions are sent, to that run only.`;}
function pick(name){
 const s=list.find(x=>x.name===name);if(!s)return;cur=name;
 $('v-title').textContent=s.name;$('v-meta').textContent=`Changed ${when(s.updated)} by ${s.updated_by} · used ${s.uses} time${s.uses===1?'':'s'}${s.last_used?', last '+when(s.last_used)+' by '+s.last_used_by:''}`;
 $('v-name').value=s.name;$('v-name').readOnly=true;$('v-desc').value=s.description;$('v-value').value='';$('v-value').required=false;
 $('v-value-label').textContent='New value (leave empty to keep the current one)';$('v-delete').disabled=false;usage(s.name);render();}
function fresh(){
 cur=null;$('v-title').textContent='New secret';$('v-meta').textContent='';$('v-name').value='';$('v-name').readOnly=false;$('v-desc').value='';
 $('v-value').value='';$('v-value').required=true;$('v-value-label').textContent='Value';$('v-delete').disabled=true;usage('');render();$('v-name').focus();}
async function save(e){
 e.preventDefault();
 const name=$('v-name').value.trim().toUpperCase(),value=$('v-value').value,body={name,description:$('v-desc').value.trim()};
 if(value)body.secret=value;
 try{const r=await call(API,body);$('v-value').value='';cur=r.name;msg(r.created?`Secret ${r.name} saved`:`Secret ${r.name} updated`);await load();}catch(x){msg(x.message,true);}}
async function remove(){
 if(!cur||!confirm(`Delete the secret ${cur}? Scripts that use $HX_SECRET_${cur} will stop working.`))return;
 try{await call(API+'/delete',{name:cur});msg(`Secret ${cur} deleted`);cur=null;await load();fresh();}catch(x){msg(x.message,true);}}
function init(){
 if(!$('v-form'))return;
 $('v-form').addEventListener('submit',save);$('v-delete').addEventListener('click',remove);$('v-new').addEventListener('click',fresh);
 $('v-search').addEventListener('input',render);$('v-name').addEventListener('input',()=>{const v=$('v-name').value.toUpperCase().replace(/[^A-Z0-9_]/g,'_');if(v!==$('v-name').value)$('v-name').value=v;usage(v);});
 usage('');}
window.hxVault={load};
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
})();
