// HX MASS DEPLOYMENT 1.0: Add a device › Many Windows computers. A four-step wizard: choose Intune, Group Policy or
// another tool, download the agent MSI (built by the server at each agent publish), follow the recipe for that tool
// with the values filled in, then watch new Windows devices arrive. Every node is built with createElement and textContent.
(()=>{'use strict';
const page=document.getElementById('enroll'),box=document.getElementById('hx-deploy');if(!page||!box)return;
const NS='http://www.w3.org/2000/svg';
function h(tag,attrs,...kids){const e=document.createElement(tag);for(const [k,v] of Object.entries(attrs||{})){if(v==null||v===false)continue;if(k==='text')e.textContent=v;else if(k==='class')e.className=v;else if(k==='tone')e.style.setProperty('--tone',v);else if(k.startsWith('on'))e.addEventListener(k.slice(2),v);else e.setAttribute(k,v===true?'':String(v));}
 for(const k of kids.flat())if(k!=null&&k!==false)e.append(k.nodeType?k:document.createTextNode(String(k)));return e;}
function icon(paths,cls='hx-icon'){const s=document.createElementNS(NS,'svg');s.setAttribute('viewBox','0 0 24 24');s.setAttribute('aria-hidden','true');s.setAttribute('class',cls);
 for(const d of paths){const p=document.createElementNS(NS,'path');p.setAttribute('d',d);p.setAttribute('fill','none');p.setAttribute('stroke','currentColor');p.setAttribute('stroke-width','1.7');p.setAttribute('stroke-linecap','round');p.setAttribute('stroke-linejoin','round');s.append(p);}return s;}
const I={
 intune:['M7 18a4.5 4.5 0 0 1-.6-8.96A6 6 0 0 1 18 8.5a4.25 4.25 0 0 1-.5 9.5H7Z','m9.5 13.5 2 2 3.5-4'],
 gpo:['M9 3h6v5H9z','M12 8v3','M5 14v-3h14v3','M12 11v3','M2.5 14h5v5h-5zM9.5 14h5v5h-5zM16.5 14h5v5h-5z'],
 tool:['M4 5h16v14H4z','m7 9 3 3-3 3','M12 15h5'],
 msi:['M6 3h8l4 4v14H6z','M14 3v4h4','M9 12h6M9 15h6M9 18h4'],
 copy:['M8 8h12v13H8z','M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3'],
 down:['M12 4v11','m7 10 5 5 5-5','M5 20h14'],
 check:['m5 12.5 4.5 4.5L19 7'],
 shield:['M12 3 5 6v5c0 4.5 3 8.3 7 10 4-1.7 7-5.5 7-10V6l-7-3Z','M12 8v5','M12 16h.01'],
 info:['M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18Z','M12 11v5','M12 8h.01'],
 ext:['M14 4h6v6','M20 4l-9 9','M18 14v6H4V6h6'],
 pulse:['M3 12h4l3-8 4 16 3-8h4']};
const METHODS={
 intune:{name:'Microsoft Intune',icon:'intune',tone:'#4cc2ff',line:'Cloud-managed Windows 10 and 11 devices',detail:'A required line-of-business or Win32 app for a device group'},
 gpo:{name:'Group Policy',icon:'gpo',tone:'#ffb454',line:'Active Directory domain computers',detail:'Software installation, assigned to computers in an OU, at startup'},
 other:{name:'Other tools',icon:'tool',tone:'#62e5ad',line:'ConfigMgr, PDQ Deploy, scripts or another RMM',detail:'One silent msiexec command line'}};
const STEPS=['Method','Package','Deploy','Track'];
const KEY='hx-deploy-v1';let prefs={};try{const v=JSON.parse(localStorage.getItem(KEY)||'{}');if(v&&typeof v==='object')prefs=v;}catch{}
const save=()=>{try{localStorage.setItem(KEY,JSON.stringify(prefs));}catch{}};
const GPO_DEFAULTS={server:'FS01',share:'HyperX$',folder:'D:\\Deploy\\HyperX',ou:'OU=Workstations,DC=example,DC=com'};
let step=1,method=METHODS[prefs.method]?prefs.method:null,intune=prefs.intune==='win32'?'win32':'lob',info=null,enabled=null,loaded=false,downloaded=false,baseline=null,since=null,timer=null,busy=false;
const gpo=Object.assign({},GPO_DEFAULTS,prefs.gpo||{});
const q=s=>"'"+String(s).replace(/'/g,"''")+"'";   // a PowerShell single-quoted string
const size=n=>n>=1048576?(n/1048576).toFixed(1)+' MB':Math.max(1,Math.round(n/1024))+' KB';
const unc=()=>`\\\\${gpo.server}\\${gpo.share}\\HyperX-Agent.msi`;
const pc=()=>info?.product_code||'{product code}';
async function copy(text,btn){const label=btn.lastChild.textContent;try{await navigator.clipboard.writeText(text);btn.lastChild.textContent=' Copied';btn.classList.add('hx-dp-copied');}catch{btn.lastChild.textContent=' Select and copy';}
 setTimeout(()=>{btn.lastChild.textContent=label;btn.classList.remove('hx-dp-copied');},1600);}
const copyBtn=(text,label='Copy')=>{const b=h('button',{type:'button',class:'button secondary hx-dp-copy','aria-label':label+': '+String(text).slice(0,60)},icon(I.copy),' '+label);b.addEventListener('click',()=>copy(typeof text==='function'?text():text,b));return b;};
function code(text,title){return h('div',{class:'hx-command-box hx-dp-code'},h('div',{class:'hx-command-head'},h('strong',{text:title||'Windows PowerShell'}),copyBtn(text)),h('pre',{tabindex:'0',text}));}
function field(label,value,hint){return h('div',{class:'hx-dp-field'},h('span',{class:'hx-dp-field-label',text:label}),h('code',{text:value}),copyBtn(value,'Copy'),hint?h('small',{text:hint}):null);}
function recipe(items){return h('ol',{class:'hx-dp-recipe'},items.map((it,i)=>h('li',{},h('span',{class:'hx-dp-num',text:String(i+1)}),h('div',{class:'hx-dp-body'},h('h4',{text:it.title}),it.text?h('p',{text:it.text}):null,...(it.extra||[])))));}
function note(kind,title,text,...extra){return h('div',{class:'hx-dp-note',['data-kind']:kind},icon(kind==='warn'?I.shield:I.info),h('div',{},h('strong',{text:title}),h('p',{text}),...extra));}
function link(href,text){return h('a',{href,target:'_blank',rel:'noopener noreferrer',class:'hx-dp-link'},text,icon(I.ext));}

// Step 1: the tool. Each card states who it suits; the prerequisites apply to every method.
function stepMethod(){
 const grid=h('div',{class:'hx-dp-methods',role:'group','aria-label':'Deployment method'});
 for(const [id,m] of Object.entries(METHODS)){const b=h('button',{type:'button',class:'hx-dp-method','aria-pressed':String(method===id),tone:m.tone},
  h('span',{class:'hx-dp-method-icon'},icon(I[m.icon])),h('span',{class:'hx-dp-method-text'},h('strong',{text:m.name}),h('small',{text:m.line}),h('em',{text:m.detail})),h('span',{class:'hx-os-indicator','aria-hidden':'true'}));
  b.addEventListener('click',()=>{method=id;prefs.method=id;save();render();});grid.append(b);}
 const reqs=[['Windows 10 1809, Windows 11, or Windows Server 2019 or later (64-bit)','Older versions need OpenSSH Client installed first.'],
  ['Windows OpenSSH Client','Built in since Windows 10 1809. The recipes show how to add it where it was removed.'],
  ['Each computer reaches this server like any agent does','Agents talk to HyperX RMM over SSH. Off-site computers need a relay or VPN.'],
  ['Agent enrollment is on','The MSI carries the same enrollment key as the one-line installer.']];
 return [h('h2',{text:'How will you deploy the agent?'}),h('p',{class:'hx-dp-lead',text:'One MSI enrolls every Windows computer it reaches: no command to type, no one at the keyboard. Pick the tool you already manage these computers with.'}),grid,
  h('div',{class:'hx-dp-reqs'},h('h3',{text:'Every computer needs'}),h('ul',{},reqs.map(([t,s])=>h('li',{},icon(I.check),h('span',{},h('strong',{text:t}),h('small',{text:s}))))))];
}

// Step 2: the MSI. Downloaded through Command (signed in, audited) and checked against the release's SHA-256.
async function download(btn,status){
 if(busy)return;busy=true;btn.disabled=true;status.dataset.state='unknown';status.textContent='Preparing HyperX-Agent.msi…';
 try{const r=await fetch('/updates/command/api/enrollment/msi',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-HX-Command':'1'},body:'{}'});
  if(!r.ok){const j=await r.json().catch(()=>({}));throw Error(j.error||'Download refused ('+r.status+')');}
  const blob=await r.blob();let checked=false;
  if(crypto?.subtle&&info?.sha256){const d=await crypto.subtle.digest('SHA-256',await blob.arrayBuffer());const hex=[...new Uint8Array(d)].map(x=>x.toString(16).padStart(2,'0')).join('');if(hex!==info.sha256)throw Error('The download does not match the release SHA-256. Try again.');checked=true;}
  const url=URL.createObjectURL(blob),a=h('a',{href:url,download:'HyperX-Agent.msi'});document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),30000);
  downloaded=true;status.dataset.state='good';status.textContent='Downloaded HyperX-Agent.msi'+(checked?' · SHA-256 verified in your browser.':'.');
  const next=document.getElementById('hx-dp-next');if(next){next.disabled=false;next.textContent='Continue';}
 }catch(e){status.dataset.state='warn';status.textContent=e.message||'Download failed.';}
 finally{busy=false;btn.disabled=false;}
}
function stepPackage(){
 const out=[h('h2',{text:'Download the agent MSI'}),h('p',{class:'hx-dp-lead',text:'HyperX RMM builds this MSI for your server every time it publishes the agent. It installs silently as SYSTEM, enrolls the computer, and then the agent keeps itself up to date.'})];
 if(!loaded){out.push(h('div',{class:'hx-enroll-status',role:'status',text:'Checking the current agent release…'}));return out;}
 if(enabled!==true){out.push(note('warn','Agent enrollment is off','Turn it on in the One computer tab first. Computers enroll with the key inside the MSI only while enrollment is on.'));return out;}
 if(!info){out.push(note('warn','This server has no MSI yet','The MSI is built with wixl. Run these two commands on the HyperX RMM server, then reload this page.',code('sudo apt install -y wixl\nsudo hxagent-release refresh-installers','Server shell (root)')));return out;}
 const status=h('div',{class:'hx-enroll-status hx-dp-status',role:'status',text:downloaded?'Downloaded HyperX-Agent.msi.':'Not downloaded yet.'});if(downloaded)status.dataset.state='good';
 const btn=h('button',{type:'button',class:'button hx-dp-download','data-hx-change':''},icon(I.down),' Download HyperX-Agent.msi');btn.addEventListener('click',()=>download(btn,status));
 out.push(h('div',{class:'hx-dp-package'},
  h('div',{class:'hx-dp-file'},h('span',{class:'hx-dp-file-icon'},icon(I.msi),h('b',{text:'MSI'})),h('div',{},h('strong',{text:'HyperX-Agent.msi'}),h('small',{text:`HyperX RMM Agent ${info.version} · ${size(info.size)} · Windows x64`})),btn),
  h('div',{class:'hx-dp-fields'},field('SHA-256',info.sha256),field('Product code',info.product_code,'Changes with every agent publish. Intune Win32 detection and msiexec /x use it.'),field('Upgrade code',info.upgrade_code,'Never changes. A newer MSI replaces an older one without touching the agent.'))),status,
  note('warn','Treat this file like a password','It contains this server\'s enrollment key: anyone who runs it on a computer that can reach the server enrolls that computer. Keep it in Intune or on a share only computers and administrators can read. If a copy leaks, give the server a new enrollment key (this stops every older MSI and install command), then download the MSI again:',code('sudo hxsentinelctl rotate-enrollment\nsudo hxagent-release refresh-installers','Server shell (root)')));
 return out;
}

// Step 3: the recipe for the chosen tool, with this release's values filled in.
function stepIntune(){
 const sw=h('div',{class:'hx-dp-tabs',role:'group','aria-label':'Intune app type'});
 for(const [id,label,sub] of [['lob','Line-of-business app','Simplest · upload the MSI as is'],['win32','Win32 app','Detection rules, dependencies, retries']]){
  const b=h('button',{type:'button','aria-pressed':String(intune===id)},h('strong',{text:label}),h('small',{text:sub}));b.addEventListener('click',()=>{intune=id;prefs.intune=id;save();render();});sw.append(b);}
 const ssh="Add-WindowsCapability -Online -Name 'OpenSSH.Client~~~~0.0.1.0'";
 const pre={title:'Optional: make sure OpenSSH Client is present',text:'Only for computers where it was removed. Devices › Scripts and remediations › Platform scripts › Add › Windows 10 and later. Upload a .ps1 with this line, run it as SYSTEM (logged-on credentials: No, 64-bit PowerShell: Yes) and assign it to the same group.',extra:[code(ssh)]};
 const assign={title:'Assign it',text:'Assignments › Required › add your device group. Start with a small pilot group, check the Track step, then widen it. Intune installs within its next check-in (usually under an hour; Sync in Company Portal speeds it up).'};
 const steps=intune==='lob'?[
  {title:'Add a line-of-business app',text:'In the Intune admin center: Apps › Windows › Create (or Add) › App type: Line-of-business app › Select.',extra:[link('https://intune.microsoft.com/#view/Microsoft_Intune_DeviceSettings/AppsWindowsMenu/~/windowsApps','Open Intune › Apps › Windows')]},
  {title:'Upload HyperX-Agent.msi and fill in the app information',extra:[h('div',{class:'hx-dp-fields'},field('Name','HyperX RMM Agent'),field('Publisher','HyperX RMM'),field('App install context','Device'),field('Ignore app version','Yes','The agent updates itself; Intune should not try to.'),field('Command-line arguments','/qn /norestart'))]},
  assign,pre]:[
  {title:'Wrap the MSI with the Microsoft Win32 Content Prep Tool',text:'Put HyperX-Agent.msi alone in a folder, then run IntuneWinAppUtil.exe (from Microsoft\'s GitHub). It writes HyperX-Agent.intunewin.',extra:[code('.\\IntuneWinAppUtil.exe -c C:\\HyperX -s HyperX-Agent.msi -o C:\\HyperX\\out -q'),link('https://github.com/microsoft/Microsoft-Win32-Content-Prep-Tool','Download the Content Prep Tool')]},
  {title:'Add a Windows app (Win32) and upload HyperX-Agent.intunewin',text:'Apps › Windows › Create › Windows app (Win32). Intune reads most fields from the MSI; check these:',extra:[h('div',{class:'hx-dp-fields'},field('Install command','msiexec /i "HyperX-Agent.msi" /qn /norestart'),field('Uninstall command',`msiexec /x ${pc()} /qn /norestart`,'Uninstalling removes the agent from the computer.'),field('Install behavior','System'),field('Device restart behavior','No specific action'),field('Detection rule','MSI · product code '+pc()),field('Requirements','64-bit · Windows 10 1809 or later'))]},
  assign,pre];
 return [h('div',{class:'hx-dp-recipe-head'},h('span',{class:'hx-dp-method-icon',tone:METHODS.intune.tone},icon(I.intune)),h('div',{},h('h2',{text:'Deploy with Microsoft Intune'}),h('p',{text:'Intune installs the MSI as SYSTEM on every device in the group, retries failures and reports each install.'}))),sw,recipe(steps)];
}
function stepGpo(){
 const input=(k,label,hint)=>{const id='hx-dp-'+k;const i=h('input',{id,value:gpo[k],autocomplete:'off',spellcheck:'false'});i.addEventListener('change',()=>{gpo[k]=i.value.trim()||GPO_DEFAULTS[k];prefs.gpo=gpo;save();render();});return h('label',{class:'hx-dp-input',for:id},h('span',{text:label}),i,h('small',{text:hint}));};
 const share=[`New-Item -ItemType Directory -Path ${q(gpo.folder)} -Force | Out-Null`,
  `New-SmbShare -Name ${q(gpo.share)} -Path ${q(gpo.folder)} -ReadAccess 'Domain Computers','Domain Admins'`,
  `icacls ${q(gpo.folder)} /inheritance:r /grant:r 'Domain Computers:(OI)(CI)RX' 'Domain Admins:(OI)(CI)F' 'Administrators:(OI)(CI)F' 'SYSTEM:(OI)(CI)F'`,
  `Copy-Item "$env:USERPROFILE\\Downloads\\HyperX-Agent.msi" ${q(gpo.folder)}`].join('\n');
 const policy=["Import-Module GroupPolicy",`New-GPO -Name 'HyperX RMM Agent' -Comment 'Installs the HyperX RMM agent at startup' | New-GPLink -Target ${q(gpo.ou)}`,
  "# Wait for the network at startup, so the install can reach the share and the server",
  "Set-GPRegistryValue -Name 'HyperX RMM Agent' -Key 'HKLM\\Software\\Policies\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon' -ValueName 'SyncForegroundPolicy' -Type DWord -Value 1"].join('\n');
 const steps=[
  {title:'Share the MSI with the computers',text:'On the file server, in an elevated Windows PowerShell. Only domain computers and administrators can read the share, because the MSI carries the enrollment key.',extra:[code(share)]},
  {title:'Create the policy and link it to the computers\' OU',text:'On a domain controller or a computer with RSAT Group Policy tools.',extra:[code(policy)]},
  {title:'Add the package (Group Policy Management)',text:'Edit the HyperX RMM Agent policy › Computer Configuration › Policies › Software Settings › Software installation › New › Package. Enter the network path below (never a local path), then choose Assigned.',extra:[h('div',{class:'hx-dp-fields'},field('Package path',unc()),field('Deployment method','Assigned'))]},
  {title:'Restart the computers',text:'Assigned software installs at the next startup. To try one computer first, run this on it and restart when asked:',extra:[code('gpupdate /force\ngpresult /r /scope computer','Command Prompt (administrator)')]}];
 return [h('div',{class:'hx-dp-recipe-head'},h('span',{class:'hx-dp-method-icon',tone:METHODS.gpo.tone},icon(I.gpo)),h('div',{},h('h2',{text:'Deploy with Group Policy'}),h('p',{text:'Every computer in the OU installs the agent at its next startup. Computers that already run the agent are left as they are.'}))),
  h('div',{class:'hx-dp-inputs'},input('server','File server','Short name, for example FS01'),input('share','Share name','A $ hides it from browsing'),input('folder','Folder on that server','Where the MSI is kept'),input('ou','Organizational unit','Distinguished name of the computers\' OU')),recipe(steps)];
}
function stepOther(){
 const one=`msiexec /i HyperX-Agent.msi /qn /norestart /l*v "%WINDIR%\\Temp\\HyperX-Agent-msi.log"`;
 const many=["$computers = Get-Content .\\computers.txt   # one computer name per line","foreach ($c in $computers) {",
  "    Copy-Item .\\HyperX-Agent.msi \"\\\\$c\\C$\\Windows\\Temp\\HyperX-Agent.msi\"",
  "    Invoke-Command -ComputerName $c -ScriptBlock {",
  "        $p = Start-Process msiexec.exe -ArgumentList '/i C:\\Windows\\Temp\\HyperX-Agent.msi /qn /norestart' -Wait -PassThru",
  "        Remove-Item C:\\Windows\\Temp\\HyperX-Agent.msi -Force",
  "        \"$env:COMPUTERNAME exit code $($p.ExitCode)\"","    }","}"].join('\n');
 const steps=[
  {title:'Silent install command',text:'For ConfigMgr, PDQ Deploy, a startup script or another RMM. It needs administrator rights (runs as SYSTEM in most tools). Exit code 0 means enrolled or already enrolled.',extra:[code(one,'Command line')]},
  {title:'Or push it to a list of computers with PowerShell remoting',text:'From an administrator workstation, with WinRM enabled on the targets and HyperX-Agent.msi in the current folder.',extra:[code(many)]},
  {title:'Uninstall, when you need to',text:'Removes the agent from the computer. Replacing the MSI with a newer one never does.',extra:[code(`msiexec /x ${pc()} /qn /norestart`,'Command line')]}];
 return [h('div',{class:'hx-dp-recipe-head'},h('span',{class:'hx-dp-method-icon',tone:METHODS.other.tone},icon(I.tool)),h('div',{},h('h2',{text:'Deploy with your own tools'}),h('p',{text:'The MSI is a standard per-machine Windows Installer package. Any tool that can run msiexec silently can deploy it.'}))),recipe(steps)];
}
function stepDeploy(){return method==='intune'?stepIntune():method==='gpo'?stepGpo():stepOther();}

// Step 4: Windows devices from the live fleet. "New" means not in the fleet when this step first loaded.
function fleetValid(d){const age=Date.now()/1000-d?.sampled;return d?.schema===1&&d.collection_ok===true&&Array.isArray(d.agents)&&age>=-5&&age<=60;}
async function fleet(){const r=await fetch('/api/agent-fleet',{credentials:'same-origin',cache:'no-store'});if(!r.ok)throw Error();const d=await r.json();if(!fleetValid(d))throw Error();return d.agents.filter(a=>a.kind==='windows'&&a.enrolled);}
// The baseline is the fleet when the wizard opened, so computers that enroll while you follow the recipe count as new.
async function snapshot(){if(baseline)return;try{const win=await fleet();if(!baseline){baseline=new Set(win.map(a=>String(a.name)));since=new Date();}}catch{}}
async function poll(){
 const host=document.getElementById('hx-dp-track');if(!host||step!==4||location.hash!=='#enroll'){clearInterval(timer);timer=null;return;}
 try{
  const win=await fleet(),names=win.map(a=>String(a.name));
  if(!baseline){baseline=new Set(names);since=new Date();}
  const fresh=win.filter(a=>!baseline.has(String(a.name))),online=win.filter(a=>a.online).length;
  const tile=(n,l,k)=>h('div',{class:'hx-dp-kpi',['data-kind']:k},h('b',{text:String(n)}),h('span',{text:l}));
  host.replaceChildren(h('div',{class:'hx-dp-kpis'},tile(win.length,'Windows devices','all'),tile(online,'Online now','online'),tile(fresh.length,'New since '+since.toLocaleTimeString([], {hour:'2-digit',minute:'2-digit'}),'new')),
   fresh.length?h('ul',{class:'hx-dp-new'},fresh.map(a=>h('li',{},h('span',{class:'hx-dp-dot',['data-on']:String(a.online===true)}),h('a',{href:`#device/${encodeURIComponent(a.name)}/agents`,text:a.name}),h('small',{text:a.online?'online · '+(a.reported_label||a.reported_version||'agent'):'waiting for its first heartbeat'})))):
   h('p',{class:'hx-dp-wait'},icon(I.pulse),'Watching for new Windows devices. This updates every 15 seconds.'));
 }catch{host.replaceChildren(h('div',{class:'hx-enroll-status',['data-state']:'warn',text:'The live device list is unavailable right now. Open All devices to check.'}));}
}
function stepTrack(){
 const log='C:\\Windows\\Temp\\HyperX-Agent-Setup.log';
 setTimeout(()=>{poll();if(!timer)timer=setInterval(poll,15000);},0);
 return [h('h2',{text:'Watch the computers arrive'}),h('p',{class:'hx-dp-lead',text:'Each computer appears here a minute or two after the MSI runs on it.'}),h('div',{id:'hx-dp-track',class:'hx-dp-track'},h('div',{class:'hx-enroll-status',role:'status',text:'Loading the live device list…'})),
  h('h3',{class:'hx-dp-sub',text:'If a computer does not show up'}),
  h('div',{class:'hx-dp-trouble'},
   h('div',{},h('strong',{text:'Read the setup log'}),h('p',{text:'Every run writes what happened, and why it stopped, to'}),field('Log',log)),
   h('div',{},h('strong',{text:'Exit code 1603'}),h('p',{text:'The installer stopped: most often OpenSSH Client is missing, or the computer cannot reach the server over SSH. The log names the reason.'})),
   h('div',{},h('strong',{text:'Installed but no heartbeat'}),h('p',{text:'The agent keeps trying every minute through the "HyperX Agent Heartbeat" scheduled task. Check that the computer reaches the server, then wait.'})))];
}

function can(n){return n===1?!!method:n===2?loaded&&enabled===true&&!!info:true;}
function render(){
 const bar=h('div',{class:'hx-stepbar','aria-label':'Mass deployment progress'},STEPS.map((s,i)=>h('span',{class:i+1<step?'hx-done':null,'aria-current':i+1===step?'step':null},h('b',{text:String(i+1)}),' '+s)));
 const body=h('div',{class:'hx-dp-step'},...(step===1?stepMethod():step===2?stepPackage():step===3?stepDeploy():stepTrack()));
 const back=h('button',{type:'button',class:'button secondary',disabled:step===1},'Back');back.addEventListener('click',()=>{step=Math.max(1,step-1);render();});
 const next=h('button',{type:'button',class:'button',id:'hx-dp-next',disabled:!can(step)},step===4?'Finish':step===2&&!downloaded?'Continue without downloading':'Continue');
 next.addEventListener('click',()=>{if(step===4){location.hash='#agents';return;}if(can(step)){step++;render();box.scrollIntoView({block:'nearest'});}});
 box.replaceChildren(bar,body,h('div',{class:'hx-wizard-footer'},back,next));
 if(step===2&&downloaded)next.textContent='Continue';
}
async function load(){
 try{const r=await fetch('/updates/command/api/enrollment',{credentials:'same-origin',cache:'no-store',headers:{'X-HX-Command':'1'}});if(!r.ok)throw Error();const j=await r.json();enabled=j.enabled===true;info=j.windows_msi&&/^[0-9a-f]{64}$/.test(j.windows_msi.sha256||'')?j.windows_msi:null;}
 catch{enabled=null;info=null;}
 loaded=true;if(!box.hidden)render();
}
// One computer / Many Windows computers: one page header, two wizards below it.
const modes=[...page.querySelectorAll('[data-enroll-mode]')],single=page.querySelector('.hx-wizard');
function mode(m){for(const b of modes)b.setAttribute('aria-pressed',String(b.dataset.enrollMode===m));const many=m==='many';box.hidden=!many;if(single)single.hidden=many;if(many){render();load();snapshot();}}
for(const b of modes)b.addEventListener('click',()=>mode(b.dataset.enrollMode));
window.addEventListener('hashchange',()=>{if(location.hash==='#enroll'&&!box.hidden)load();});
})();
