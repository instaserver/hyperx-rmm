/* HX FIND 1.0: "Find a setting or page" on Administration › Settings. Searches every page in the sidebar (read from the
   sidebar itself, so a new page is found without a change here) and the settings that live on other pages (SETTINGS).
   The box sits inside the page's own header; the results are a plain list under it, not a second card. */
(()=>{'use strict';
const SETTINGS=[
 ['Administrator networks','settings','who may open HX RMM, allowed networks, lockout, ip ranges'],
 ['Agent networks','settings','where agents may download from, allowed networks'],
 ['Extra compact, reduce animations','settings','appearance, density, motion, interface defaults'],
 ['Data kept on this server','settings','disk space, free space, retention, how long, cleanup, size'],
 ['Notification channels','notifications','e-mail, smtp, teams, slack, ntfy, gotify, discord, pushover, matrix, webhook, push, channel'],
 ['Severity routing and quiet hours','notifications','info, warning, critical, quiet hours, time zone, test each severity'],
 ['On-call rota','notifications','on call, pager, rota, rotation, shift, handover, override, page'],
 ['Alert rules and thresholds','alerts','cpu, memory, disk, offline, threshold, rule, learned baselines'],
 ['Disk full forecast','alerts','forecast, disk full, days, growth'],
 ['Patch rings and approval','patches','ring, pilot, broad, auto-approve, deferral, patch policy'],
 ['Maintenance windows','policies','maintenance, window, reboot, schedule, quiet'],
 ['Device policies','policies','policy, assignment, group, client, inheritance'],
 ['Automatic app updates','software','catalog, app updates, third-party, chrome, firefox, 7-zip'],
 ['Package mirror','repositories','apt, mirror, repository, proxy, cache'],
 ['ACME and DNS provider','cert-setup','acme, lets encrypt, dns provider, cloudflare, route 53, azure, hetzner, desec, rfc 2136, bind, tsig, token, account'],
 ['SSL scan targets','cert-scans','tls scan, ports, targets, weak ciphers'],
 ['Your account security: passkeys, security keys, authenticator apps','security','my account, security, passkey, security key, yubikey, hardware token, totp, authenticator, two-factor, 2fa, mfa, recovery codes, change password, sign out everywhere, sessions'],
 ['Users, two-factor and roles','users','user, password, two-factor, 2fa, totp, role, permission, rbac, passkey, webauthn, security key, yubikey, windows hello'],
 ['OpenID Connect sign-in','users','oidc, openid, single sign-on, sso, entra, directory'],
 ['Four-eyes approvals','approvals','approval, second person, four eyes, step-up'],
 ['API tokens','api','api, token, rest, scope, expiry'],
 ['Webhooks','api','webhook, receiver, signature, hmac, retry, delivery'],
 ['Server backups','backups','server backup, keep, schedule, offsite, standby, restore'],
 ['Device file backup','device-backups','file backup, schedule, retention, s3, proxmox backup server'],
 ['Image backup','device-backups','image, bare metal, s3, retention'],
 ['Anti-Virus policy','antivirus','antivirus, av, real-time, quarantine, isolation, signatures, policy'],
 ['Local admin password rotation','local-admin','laps, local administrator, password, rotation, length'],
 ['Recovery keys','recovery-keys','bitlocker, filevault, recovery key, escrow'],
 ['Session recording retention','recordings','recording, retention, terminal, desktop, session'],
 ['Audit log','audit','audit, hash chain, verify, siem, export'],
 ['Release channel and updates','updates','update center, upgrade, pre-release, channel, build, version'],
 ['High availability standby','ha','ha, standby, failover, replication, promote'],
 ['Client portal','portal','portal, client contacts, title, phone, welcome, mobile'],
 ['Help request settings','help','help request, screenshot, ticket, tray'],
 ['Ticket settings','tickets','psa, ticket, sla, business hours, contract, priority'],
 ['Clients, sites and custom fields','clients','client, site, custom field, contract'],
 ['Device groups and tags','groups','group, tag, dynamic rule, static'],
 ['Agent installer and enrollment','enroll','install, enroll, agent, installer, token, msi, deb'],
 ['Workflows','automation','automation, workflow, trigger, action, template, schedule'],
 ['Script Library secrets','scripts','script, secret, vault, variable, library'],
 ['Scheduled reports','reports','report, schedule, monthly, client report, e-mail, logo'],
 ['Report builder (custom reports)','reports','custom report, report builder, columns, filter, warranty, serial, csv export'],
 ['Configuration checks','checks','compliance, configuration, baseline, script block logging, cis'],
 ['Vulnerability feeds','int-vuln','osv, msrc, epss, kev, feed, cve'],
 ['SIEM export','int-siem','siem, syslog, splunk, elastic, export'],
 ['Uptime probes','probes','probe, uptime, http, port, ping, certificate, website'],
 ['Network discovery','netmap','discovery, scan, subnet, snmp, arp'],
 ['SNMP traps','network','snmp trap, trap receiver, link down, inform, udp 162, network devices'],
 ['Integrations','integrations','integration, setup wizard, proxmox, synology, portainer, ups, unifi'],
];
const norm=s=>String(s||'').toLowerCase().normalize('NFKD').replace(/[\u0300-\u036f]/g,'');
function pages(){const out=[];let group='Workspace';
 const nav=document.getElementById('hx-sidebar');if(!nav)return out;
 for(const n of nav.querySelectorAll('.hx-nav-label,.hx-group-button,a[data-tab]')){
  if(!n.matches('a[data-tab]')){const t=n.textContent.trim();if(t)group=t===t.toUpperCase()?t.charAt(0)+t.slice(1).toLowerCase():t;continue;}
  const label=n.textContent.trim();if(label)out.push({label,where:group,hash:n.dataset.tab,words:group});}
 return out;}
function index(){const p=pages(),names=new Map(p.map(x=>[x.hash,x]));
 return p.concat(SETTINGS.map(([label,hash,words])=>({label,hash,words,where:names.has(hash)?names.get(hash).where+' › '+names.get(hash).label:'Settings',setting:true})));}
function search(q,items){q=norm(q).trim();if(!q)return [];const terms=q.split(/\s+/);
 return items.map(x=>{const l=norm(x.label),w=norm(x.words);let score=0;
   for(const t of terms){if(l.startsWith(t))score+=4;else if(l.includes(t))score+=3;else if(w.includes(t))score+=1;else return null;}
   return {x,score:score+(x.setting?0:0.5)};}).filter(Boolean).sort((a,b)=>b.score-a.score||a.x.label.localeCompare(b.x.label)).slice(0,12).map(r=>r.x);}
function mount(){const sec=document.getElementById('settings'),head=sec&&sec.querySelector(':scope>.pagehead');if(!head||head.querySelector('.hx-find'))return;
 const box=document.createElement('div');box.className='hx-find';
 const input=document.createElement('input');input.type='search';input.placeholder='Find a setting or page…';input.setAttribute('aria-label','Find a setting or page');input.autocomplete='off';
 const list=document.createElement('ul');list.className='hx-find-results';list.setAttribute('role','list');list.hidden=true;
 box.append(input);head.append(box);head.after(list);
 let items=null;
 input.addEventListener('input',()=>{items=items||index();const found=search(input.value,items);
  list.replaceChildren(...found.map(x=>{const li=document.createElement('li'),a=document.createElement('a'),s=document.createElement('small');
    a.href='#'+x.hash;a.textContent=x.label;s.textContent=x.where;li.append(a,s);return li;}));
  if(input.value.trim()&&!found.length){const li=document.createElement('li');li.className='muted';li.textContent='Nothing matches. Try a shorter word.';list.append(li);}
  list.hidden=!input.value.trim();});
 input.addEventListener('keydown',e=>{if(e.key==='Enter'){const a=list.querySelector('a');if(a){e.preventDefault();location.hash=a.getAttribute('href');}}if(e.key==='Escape'){input.value='';list.hidden=true;}});}
window.hxFind={SETTINGS,search,index};
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',mount);else mount();
})();
