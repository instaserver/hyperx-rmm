'use strict';
// Enterprise integrations 1.0.0: SIEM export, ticketing, Intune and Entra ID device sync. Uses the helpers of
// integrations.js ($, el, api, msg, guard, table, when, wizard, tag, S, load). All data is rendered as text (CSP: no
// inline script or style).
function ebtn(text,cls,fn){const b=el('button',cls,text);b.type='button';b.addEventListener('click',()=>fn(b));return b;}
function elink(href,text){const a=el('a','',text);a.href=href;a.target='_blank';a.rel='noopener noreferrer';return a;}
function fail(box,title,e,hints){const r=el('div','result bad');r.append(el('h3','',title),el('p','',e.message));if(hints?.childElementCount)r.append(hints);box.replaceChildren(r);}
function hintList(t,rules){const h=el('ul','hints');for(const [re,text] of rules)if(re.test(t))h.append(el('li','',text));return h;}

// ================================================================ SIEM export
const SRC_LABEL={audit:'audit log',incidents:'incidents',vulnerabilities:'vulnerabilities'};
function renderSiem(){
 const X=S.siem||{},t=$('siem-tag'),box=$('siem-summary');box.replaceChildren();
 const on=X.configured&&X.enabled,dl=X.delivery||{};
 t.textContent=on?(dl.last_error?'Not delivering':'Sending'):X.configured?'Off':'Off';t.className='tag'+(on?(dl.last_error?' bad':' ok'):'');
 if(X.configured){
  box.append(el('p','small',`${X.host}:${X.port}/${X.transport.toUpperCase()} · ${X.format.toUpperCase()} · ${Object.keys(SRC_LABEL).filter(k=>X.sources?.[k]).map(k=>SRC_LABEL[k]).join(', ')}`+(X.min_severity?` · severity ${X.min_severity} and up`:'')+(on?'':' · turned off')));
  box.append(el('p','small muted',`${dl.sent||0} events sent`+(dl.last_sent?`, last ${when(dl.last_sent)}`:'')+(X.pinned?' · self-signed certificate trusted by fingerprint':'')+(X.changed_by?` · set up by ${X.changed_by}`:'')));
  if(dl.last_error)box.append(el('p','small warn-text',`Cannot deliver since ${when(dl.error_since)}: ${dl.last_error}. Events are kept and sent when the SIEM answers again`+(X.backlog?` (${X.backlog} audit records waiting).`:'.')));
 }else box.append(el('p','small muted','Not set up.'));
 $('siem-open').textContent=X.configured?(on?'Change':'Turn on again'):'Set up SIEM export';$('siem-off').hidden=!on;}
let xwPin=null,xwOk=false;
const XW=wizard($('xw'),{onStep(n){if(n===2)fillSiemCheck();if(n===4){xwOk=false;$('xw-save').disabled=true;$('xw-result').replaceChildren();$('xw-cert').hidden=true;}}});
function xwBody(){return {host:$('xw-host').value.trim(),port:Number($('xw-port').value)||0,transport:$('xw-transport').value,format:$('xw-format').value,facility:Number($('xw-facility').value),
 min_severity:Number($('xw-sev').value),sources:{audit:$('xw-s-audit').checked,incidents:$('xw-s-incidents').checked,vulnerabilities:$('xw-s-vulnerabilities').checked},pin:xwPin};}
function fillSiemCheck(){const b=xwBody(),h=b.host||'siem.example.com',p=b.port||514;
 $('xw-check').textContent=b.transport==='udp'?`logger --udp --server ${h} --port ${p} --rfc5424 'HyperX RMM port check'`:
  b.transport==='tls'?`openssl s_client -connect ${h}:${p} -brief </dev/null`:`timeout 5 bash -c 'exec 3<>/dev/tcp/${h}/${p}' && echo open`;}
$('xw-transport').addEventListener('change',()=>{const p=$('xw-port'),v=$('xw-transport').value;if(['514','6514','5514'].includes(p.value)||!p.value)p.value=v==='tls'?6514:514;xwPin=null;});
$('xw-addr-next').addEventListener('click',e=>{const b=xwBody();
 if(!/^[A-Za-z0-9]([A-Za-z0-9.-]{0,252})$/.test(b.host)){e.stopImmediatePropagation();msg('Enter only the SIEM\'s host name or IP address, for example siem.example.com.',true);return;}
 if(!(b.port>=1&&b.port<=65535)){e.stopImmediatePropagation();msg('Enter a port from 1 to 65535.',true);return;}
 if(!Object.values(b.sources).some(Boolean)){e.stopImmediatePropagation();msg('Choose at least one kind of event to send.',true);return;}msg('');},true);
function siemCert(c,mismatch){const box=$('xw-cert');box.hidden=false;box.replaceChildren();const r=el('div','result');
 r.append(el('h3','',mismatch?'The certificate changed':'The SIEM uses a certificate that is not publicly trusted'),
  el('p','small','That is normal for a self-signed certificate or an internal CA. Compare the SHA-256 fingerprint below with the one on the SIEM before trusting it, for example with: openssl x509 -in <the input\'s certificate> -noout -fingerprint -sha256'));
 const dl=el('div','small');for(const [k,v] of [['Subject',c.subject],['Issuer',c.issuer],['Expires',c.notafter]])if(v)dl.append(el('div','',k+': '+v));
 r.append(dl,el('p','fpr',c.sha256.match(/../g).join(':').toUpperCase()));
 const lab=el('label','check-label'),cb=el('input');cb.type='checkbox';cb.addEventListener('change',()=>{xwPin=cb.checked?c.sha256:null;});lab.append(cb,' I compared the fingerprint. Trust this certificate for the SIEM.');
 r.append(lab,ebtn('Test again with this certificate','',b=>{if(!xwPin){msg('Tick the box first, after comparing the fingerprint.',true);return;}siemTest(b);}));box.append(r);}
async function siemTest(btn){await guard(btn,async()=>{msg('');$('xw-result').replaceChildren();$('xw-save').disabled=true;xwOk=false;
 try{const d=await api('siem/test',xwBody());$('xw-cert').hidden=true;const r=el('div','result ok');
  r.append(el('h3','','Test event sent'),el('p','small',d.note),el('p','small muted','A message looks like this:'),el('pre','fpr',d.sample));$('xw-result').append(r);xwOk=true;$('xw-save').disabled=false;}
 catch(e){if(e.data?.certificate){siemCert(e.data.certificate,/different certificate/.test(e.message));return;}
  fail($('xw-result'),'Not sent',e,hintList(e.message,[[/name not found/,'The RMM server cannot resolve this name. Use the IP address, or add the name to your DNS.'],
   [/refused|timed out|no route/,'Check the port and that the SIEM\'s syslog input listens on it, and that a firewall allows the RMM server (step 2 has a check command).'],
   [/TLS/,'Is the input really TLS? Choose TCP for a plain syslog input (Wazuh\'s is plain TCP).']]));}});}
$('xw-test').addEventListener('click',()=>siemTest($('xw-test')));
$('xw-save').addEventListener('click',()=>guard($('xw-save'),async()=>{if(!xwOk)return;await api('siem/save',Object.assign(xwBody(),{backfill_days:Number($('xw-backfill').value)}));$('xw').hidden=true;msg('SIEM export saved. New events are sent within a few seconds.');await load();}));
$('siem-open').addEventListener('click',()=>{const X=S.siem||{};xwPin=null;
 if(X.configured){$('xw-host').value=X.host;$('xw-transport').value=X.transport;$('xw-port').value=X.port;$('xw-format').value=X.format;$('xw-facility').value=String(X.facility??16);$('xw-sev').value=String(X.min_severity||0);
  for(const k of Object.keys(SRC_LABEL))$('xw-s-'+k).checked=!!X.sources?.[k];}
 $('xw-backfill').value='0';XW.open();});
$('siem-off').addEventListener('click',()=>{if(confirm('Turn the SIEM export off? Nothing more is sent until you turn it on again; it then starts with new events.'))guard($('siem-off'),async()=>{await api('siem/off',{});msg('SIEM export turned off.');await load();});});

// ================================================================ Ticketing
const PROV={jira:'Jira',servicenow:'ServiceNow',zendesk:'Zendesk',webhook:'Webhook'};
const LEVEL_CLASS={critical:'bad',high:'bad',warning:'warn',medium:'warn',low:''};
function ticketCell(c){
 if(c.ticket){const s=el('span','ent-inline');s.append(c.ticket.url?elink(c.ticket.url,c.ticket.id):el('span','',c.ticket.id),el('span','muted small',' '+when(c.ticket.created)));
  s.append(ebtn('Forget','secondary small',b=>{if(confirm(`Forget ticket ${c.ticket.id}? It stays in ${PROV[S.tickets.provider]}; HyperX RMM can then open a new one for this.`))guard(b,async()=>{await api('tickets/forget',{ref:c.ref});await load();});}));return s;}
 const s=el('span','ent-inline');
 if(c.failure)s.append(el('span','small warn-text','Failed: '+c.failure.error+' '));
 s.append(ebtn('Create ticket','small',b=>guard(b,async()=>{const d=await api('tickets/create',{ref:c.ref});msg(`Ticket ${d.ticket.id} opened in ${PROV[S.tickets.provider]}.`);await load();})));
 if(c.auto)s.append(el('span','muted small',' (automatic rule)'));return s;}
function renderTickets(){
 const T=S.tickets||{},t=$('tickets-tag'),box=$('tickets-summary');box.replaceChildren();
 t.textContent=T.configured?PROV[T.provider]:'Not connected';t.className='tag'+(T.configured?' ok':'');
 $('tickets-open').textContent=T.configured?'Change':'Connect ticketing';$('tickets-remove').hidden=!T.configured;
 if(!T.configured){box.append(el('p','small muted','Not connected.'));return;}
 const a=T.auto||{},auto=[a.incidents!=='off'&&`incidents (${a.incidents} and up)`,a.vulnerabilities!=='off'&&`vulnerabilities (${a.vulnerabilities==='kev'?'known exploited':a.vulnerabilities+' and up'})`].filter(Boolean);
 box.append(el('p','small',`${T.url}`+(T.project?` · project ${T.project} (${T.issue_type})`:'')+(T.account?` · as ${T.account}`:'')+` · ${T.opened||0} tickets opened`),
  el('p','small muted','Automatic tickets: '+(auto.length?auto.join(', '):'off (by hand only)')+(T.changed_by?` · set up by ${T.changed_by}`:'')));
 const inc=T.incidents||[],vul=T.vulnerabilities||[];
 box.append(el('h3','','Open incidents'));
 box.append(inc.length?table(['Level','Subject','Condition','Since','Ticket'],inc.map(c=>[tag(c.severity,LEVEL_CLASS[c.severity]),c.subject,c.message+(c.maintenance?' (maintenance)':''),when(c.since),ticketCell(c)])):el('p','small muted','No open incidents.'));
 box.append(el('h3','','Open vulnerabilities'));
 box.append(vul.length?table(['Level','CVE','Devices','Ticket'],vul.slice(0,50).map(c=>[tag(c.severity+(c.kev?' · KEV':''),LEVEL_CLASS[c.severity]),c.cve+(c.cvss!=null?` (CVSS ${c.cvss})`:''),c.count+': '+(c.devices||[]).slice(0,4).join(', ')+(c.count>4?' …':''),ticketCell(c)])):el('p','small muted','No open vulnerabilities (or the vulnerability feeds are off).'));
 if(vul.length>50)box.append(el('p','small muted',`${vul.length-50} more on the Vulnerabilities page.`));}
let twOk=false;
const TW=wizard($('tw'),{onStep(n){if(n===2)twHelp();if(n===3)twFields();if(n===5){twOk=false;$('tw-save').disabled=true;$('tw-result').replaceChildren();
 $('tw-test-what').textContent=$('tw-provider').value==='webhook'?'HyperX RMM sends one ticket.test event to the address. It does not create a ticket.':'HyperX RMM signs in and reads the account'+($('tw-provider').value==='jira'?' and the project':'')+'. It does not create a ticket.';}}});
function twHelp(){const p=$('tw-provider').value;for(const x of document.querySelectorAll('.tw-help'))x.hidden=x.dataset.provider!==p;}
function twFields(){const p=$('tw-provider').value,T=S.tickets||{};
 $('tw-url').placeholder={jira:'https://example.atlassian.net',servicenow:'https://example.service-now.com',zendesk:'https://example.zendesk.com',webhook:'https://hooks.example.com/hyperx-tickets'}[p];
 $('tw-user-label').textContent={jira:'Jira account e-mail (Cloud); empty for a Data Center personal access token',servicenow:'ServiceNow user name',zendesk:'Zendesk agent e-mail'}[p]||'';
 $('tw-user-field').hidden=p==='webhook';$('tw-secret-label').textContent={jira:'API token or personal access token',servicenow:'Password',zendesk:'API token',webhook:'Signing secret'}[p];
 $('tw-jira').hidden=p!=='jira';$('tw-snow').hidden=p!=='servicenow';$('tw-secret-note').hidden=!(T.configured&&T.provider===p&&T.secret_set);}
function twBody(){const p=$('tw-provider').value;return {provider:p,url:$('tw-url').value.trim(),user:p==='webhook'?'':$('tw-user').value.trim(),secret:$('tw-secret').value,
 project:$('tw-project').value.trim().toUpperCase(),issue_type:$('tw-issue-type').value.trim(),assignment_group:$('tw-group').value.trim(),auto:{incidents:$('tw-auto-inc').value,vulnerabilities:$('tw-auto-vuln').value}};}
$('tw-show').addEventListener('click',()=>{const i=$('tw-secret');i.type=i.type==='password'?'text':'password';$('tw-show').textContent=i.type==='password'?'Show':'Hide';});
$('tw-addr-next').addEventListener('click',e=>{const b=twBody(),T=S.tickets||{};let bad='';
 if(!/^https:\/\/[^\s/]+/i.test(b.url.includes('://')?b.url:'https://'+b.url))bad='Enter the https:// address.';
 else if(b.provider==='jira'&&!/^[A-Z][A-Z0-9_]{0,19}$/.test(b.project))bad='Enter the Jira project key, for example OPS.';
 else if(b.provider==='servicenow'&&!b.user)bad='Enter the ServiceNow user name.';
 else if(b.provider==='zendesk'&&!b.user.includes('@'))bad='Enter the agent\'s e-mail address.';
 else if(!b.secret&&!(T.configured&&T.provider===b.provider&&T.secret_set))bad='Enter the '+$('tw-secret-label').textContent.toLowerCase()+'.';
 if(bad){e.stopImmediatePropagation();msg(bad,true);}else msg('');},true);
const TW_HINTS=[[/401|refused/,'The user name or token was refused. Jira Cloud: the e-mail of the account and its API token. Zendesk: the agent e-mail and an API token with token access turned on.'],
 [/403/,'The account lacks rights: it must be able to browse the project and create issues (Jira), have the itil role (ServiceNow) or be an agent (Zendesk).'],
 [/404/,'Check the address (only the site, for example https://example.atlassian.net) and the project key.'],
 [/not found|resolve/,'The RMM server cannot resolve this name. Check the address.'],[/Certificate/,'The certificate is not trusted by the RMM server. Use the system\'s public address.']];
$('tw-test').addEventListener('click',()=>guard($('tw-test'),async()=>{$('tw-result').replaceChildren();$('tw-save').disabled=true;twOk=false;
 try{const d=await api('tickets/test',twBody());const r=el('div','result ok');
  r.append(el('h3','',$('tw-provider').value==='webhook'?'The webhook answered':'Signed in as '+d.account),el('p','small',d.project?`Project ${d.project}. Issue types: ${(d.issue_types||[]).join(', ')}.`:d.role?`Zendesk role: ${d.role}.`:d.table?'Can read the incident table.':'The test event was accepted.'));
  $('tw-result').append(r);twOk=true;$('tw-save').disabled=false;}
 catch(e){fail($('tw-result'),'Not connected',e,hintList(e.message,TW_HINTS));}}));
$('tw-save').addEventListener('click',()=>guard($('tw-save'),async()=>{if(!twOk)return;await api('tickets/save',twBody());$('tw').hidden=true;$('tw-secret').value='';msg('Ticketing connected. Use "Create ticket" next to an incident or a vulnerability.');await load();}));
$('tickets-open').addEventListener('click',()=>{const T=S.tickets||{};
 if(T.configured){$('tw-provider').value=T.provider;$('tw-url').value=T.provider==='webhook'?'':T.url||'';$('tw-user').value=T.user||'';$('tw-project').value=T.project||'';$('tw-issue-type').value=T.issue_type||'Task';$('tw-group').value=T.assignment_group||'';
  $('tw-auto-inc').value=T.auto?.incidents||'off';$('tw-auto-vuln').value=T.auto?.vulnerabilities||'off';}
 $('tw-secret').value='';TW.open();});
$('tw-provider').addEventListener('change',()=>{$('tw-secret').value='';});
$('tickets-remove').addEventListener('click',()=>{if(confirm('Disconnect ticketing? Tickets already opened stay in the ticketing system, and automatic tickets stop.'))guard($('tickets-remove'),async()=>{await api('tickets/remove',{});msg('Ticketing disconnected.');await load();});});

// ================================================================ Intune and Entra ID
const ISTATUS={managed:['Managed','ok'],noncompliant:['Not compliant','bad'],stale:['Stale in Intune','warn'],managed_other:['Managed (other MDM)','ok'],entra_only:['Entra ID only','warn'],unmanaged:['Unmanaged','bad']};
let intuneFilter='problems';
function renderIntune(){
 const I=S.intune||{},R=I.report||{},t=$('intune-tag'),box=$('intune-summary');box.replaceChildren();
 $('intune-open').textContent=I.configured?'Change':'Connect Intune';$('intune-remove').hidden=!I.configured;$('intune-sync').hidden=!I.configured;
 if(!I.configured){t.textContent='Not connected';t.className='tag';box.append(el('p','small muted','Not connected.'));return;}
 const c=R.counts||{},bad=(c.unmanaged||0)+(c.entra_only||0)+(c.noncompliant||0)+(c.stale||0);
 t.textContent=R.error&&!R.devices?'Sync failed':bad?bad+' to check':'All managed';t.className='tag'+(R.error&&!R.devices?' bad':bad?' warn':' ok');
 box.append(el('p','small',`Tenant ${I.tenant_id} · every ${I.interval_hours} h · last sync ${when(R.synced)}`+(I.changed_by?` · connected by ${I.changed_by}`:'')));
 if(R.error)box.append(el('p','small warn-text',`Last sync failed ${when(R.error_at)}: ${R.error}`));
 if(R.intune_note)box.append(el('p','small warn-text',R.intune_note));
 if(!R.devices)return;
 box.append(el('p','small',`${c.rmm} HyperX devices: ${c.managed} managed, ${c.noncompliant} not compliant, ${c.stale} stale, ${c.entra_only} Entra ID only, ${c.unmanaged} unmanaged`+(c.managed_other?`, ${c.managed_other} by another MDM`:'')+`. Intune has ${c.intune} devices, ${c.not_in_rmm} of them without the HyperX agent.`));
 const bar=el('div','ent-bar');for(const [k,label] of [['problems','To check'],['all','All HyperX devices'],['extra','In Intune, no agent']]){const b=ebtn(label,'small'+(intuneFilter===k?'':' secondary'),()=>{intuneFilter=k;renderIntune();});bar.append(b);}box.append(bar);
 if(intuneFilter==='extra'){const x=R.not_in_rmm||[];box.append(x.length?table(['Device','OS','Compliance','Last check-in','User'],x.slice(0,300).map(d=>[d.name,d.os||'—',d.compliance,when(d.last_sync),d.user||'—'])):el('p','small muted','Every Intune device has the HyperX agent.'));return;}
 const rows=(R.devices||[]).filter(d=>intuneFilter==='all'||!['managed','managed_other'].includes(d.status));
 box.append(rows.length?table(['Device','Type','Status','Intune','Entra ID'],rows.slice(0,500).map(d=>{const [label,cls]=ISTATUS[d.status]||[d.status,''];
  return [d.name,d.kind,tag(label,cls),d.intune?`${d.intune.compliance}, check-in ${when(d.intune.last_sync)}`+(d.intune.duplicates?` (${d.intune.duplicates+1} records)`:''):'not enrolled',d.entra?`${d.entra.trust||'registered'}, sign-in ${when(d.entra.last_sign_in)}`:'not found'];})):el('p','small muted','Nothing to check: every HyperX device is managed and compliant.'));}
let iwOk=false;
const IW=wizard($('iw'),{onStep(n){if(n===3)$('iw-secret-note').hidden=!(S.intune?.configured&&S.intune.secret_set);if(n===4){iwOk=false;$('iw-save').disabled=true;$('iw-result').replaceChildren();}}});
function iwBody(){return {tenant_id:$('iw-tenant').value.trim(),client_id:$('iw-client').value.trim(),client_secret:$('iw-secret').value.trim(),interval_hours:Number($('iw-hours').value),stale_days:Number($('iw-stale').value)||30,notify:$('iw-notify').checked};}
const GUID_RE=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
$('iw-show').addEventListener('click',()=>{const i=$('iw-secret');i.type=i.type==='password'?'text':'password';$('iw-show').textContent=i.type==='password'?'Show':'Hide';});
$('iw-ids-next').addEventListener('click',e=>{const b=iwBody();let bad='';
 if(!GUID_RE.test(b.tenant_id)&&!/^[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$/.test(b.tenant_id))bad='Enter the Directory (tenant) ID from the app registration\'s Overview.';
 else if(!GUID_RE.test(b.client_id))bad='Enter the Application (client) ID: a GUID from the app registration\'s Overview.';
 else if(!b.client_secret&&!(S.intune?.configured&&S.intune.secret_set))bad='Paste the client secret\'s Value.';
 else if(GUID_RE.test(b.client_secret))bad='This looks like the Secret ID. Paste the secret\'s Value instead (shown once, when it was created).';
 if(bad){e.stopImmediatePropagation();msg(bad,true);}else msg('');},true);
$('iw-test').addEventListener('click',()=>guard($('iw-test'),async()=>{$('iw-result').replaceChildren();$('iw-save').disabled=true;iwOk=false;
 try{const d=await api('intune/test',iwBody()),c=d.counts,r=el('div','result ok');
  r.append(el('h3','','Connected to Microsoft Graph'),el('p','small',`Intune: ${d.intune?c.intune+' devices':'not readable'} · Entra ID: ${c.entra} devices. Of your ${c.rmm} HyperX devices: ${c.managed} managed, ${c.noncompliant} not compliant, ${c.entra_only} Entra ID only, ${c.unmanaged} unmanaged.`));
  if(d.intune_note)r.append(el('p','small warn-text',d.intune_note));$('iw-result').append(r);iwOk=true;$('iw-save').disabled=false;}
 catch(e){fail($('iw-result'),'Not connected',e,hintList(e.message,[[/403|consent/,'In the app registration, open API permissions and click "Grant admin consent". It can take a few minutes to apply.'],[/Secret ID|secret is wrong/,'Create a new client secret and copy its Value.'],[/reach|DNS|Timed out/,'The RMM server needs outbound HTTPS (port 443) to login.microsoftonline.com and graph.microsoft.com.']]));}}));
$('iw-save').addEventListener('click',()=>guard($('iw-save'),async()=>{if(!iwOk)return;await api('intune/save',iwBody());$('iw').hidden=true;$('iw-secret').value='';msg('Intune and Entra ID sync connected.');await load();}));
$('intune-open').addEventListener('click',()=>{const I=S.intune||{};if(I.configured){$('iw-tenant').value=I.tenant_id||'';$('iw-client').value=I.client_id||'';$('iw-hours').value=String(I.interval_hours||6);$('iw-stale').value=I.stale_days||30;$('iw-notify').checked=!!I.notify;}
 $('iw-secret').value='';IW.open();});
$('intune-sync').addEventListener('click',()=>guard($('intune-sync'),async()=>{await api('intune/sync',{});msg('Intune and Entra ID synced.');await load();}));
$('intune-remove').addEventListener('click',()=>{if(confirm('Disconnect Intune? The stored IDs, secret and report are deleted. Nothing changes in Intune or Entra ID; delete the app registration there if you no longer need it.'))guard($('intune-remove'),async()=>{await api('intune/remove',{});msg('Intune disconnected.');await load();});});

// ?only=tickets&setup=jira (the Tickets page's getting-started wizard): open the ticketing wizard once, on that system's
// credential step, unless ticketing is already connected.
const SETUP=new URLSearchParams(location.search).get('setup');let setupDone=false;
function ticketsSetup(){if(setupDone||!SETUP||!PROV[SETUP]||!S)return;setupDone=true;if((S.tickets||{}).configured)return;
 $('tw-provider').value=SETUP;$('tw-secret').value='';TW.open();TW.show(2);}
window.hxEnterpriseRender=function(){renderSiem();renderTickets();renderIntune();ticketsSetup();};
if(S)window.hxEnterpriseRender();
