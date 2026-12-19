/* HX SSL AUTOMATION 1.0.0: Certificate Management (its own sidebar section).
 *  #certificates    managed certificates: issue (ACME, internal CA, CSR), import, renew, install on devices, export, revoke
 *  #cert-expiry     expiry monitoring: Nginx Proxy Manager and watched endpoints (filled by app.js from the compliance
 *                   scan) and every certificate Certificate Management knows, soonest first
 *  #cert-inventory  certificates discovered on devices (web servers, IIS, Remote Desktop, certificate stores)
 *  #cert-scans      SSL/TLS scans of host names, addresses and ranges
 *  #cert-setup      ACME accounts, Windows Server CAs, DNS providers, the internal CA and settings
 * Data and changes go through the Remote broker (/updates/remote/certs/api/), which checks the role and writes every
 * request to the audit log. Everything from devices and CAs is shown as text (textContent), never as HTML. */
(() => {
'use strict';
const API = '/updates/remote/certs/api/';
const PAGES = ['certificates', 'cert-expiry', 'cert-inventory', 'cert-scans', 'cert-setup'];
const $ = id => document.getElementById(id);
function h(tag, attrs, ...kids) {
 const e = document.createElement(tag);
 for (const [k, v] of Object.entries(attrs || {})) {
  if (v === undefined || v === null || v === false) continue;
  if (k === 'text') e.textContent = v;
  else if (k === 'class') e.className = v;
  else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
  else if (k === 'value') e.value = v;
  else if (k === 'checked') e.checked = !!v;
  else e.setAttribute(k, v === true ? '' : v);
 }
 for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
 return e;
}
const page = () => location.hash.slice(1).split('?')[0];
const ro = () => typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true;
const day = t => Number.isFinite(t) && t > 0 ? new Date(t * 1000).toLocaleDateString(undefined, {year: 'numeric', month: 'short', day: '2-digit'}) : '—';
const when = t => Number.isFinite(t) && t > 0 ? new Date(t * 1000).toLocaleString(undefined, {year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit'}) : '—';
const ago = t => { if (!Number.isFinite(t) || t <= 0) return 'never'; const s = Math.max(0, Date.now() / 1000 - t); return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 172800 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' days ago'; };
const daysLeft = t => Number.isFinite(t) && t > 0 ? Math.floor((t - Date.now() / 1000) / 86400) : null;

async function call(path, body, opt = {}) {
 const init = opt.get ? {credentials: 'same-origin', cache: 'no-store'} : {method: 'POST', credentials: 'same-origin', cache: 'no-store',
  headers: {'Content-Type': opt.raw ? 'text/plain' : 'application/json'}, body: JSON.stringify(body || {})};
 const r = await fetch(API + path, init);
 if (r.status === 401) { location.replace('/auth/'); throw Error('Signed out'); }
 if (opt.blob && r.ok) return r;
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (!r.ok) throw Error(j.error || (r.status === 403 ? 'Not allowed for your role' : 'Request failed (' + r.status + ')'));
 return j;
}
async function save(resp) {
 const cd = resp.headers.get('Content-Disposition') || '', m = /filename="([^"]+)"/.exec(cd);
 const url = URL.createObjectURL(await resp.blob());
 const a = h('a', {href: url, download: m ? m[1] : 'download'}); document.body.append(a); a.click(); a.remove();
 setTimeout(() => URL.revokeObjectURL(url), 5000);
}
const pill = (level, text) => h('span', {class: 'cm-pill cm-' + level, text});
function expiry(t, warn = 30, crit = 7) {
 const d = daysLeft(t);
 if (d === null) return pill('muted', 'No certificate');
 if (d < 0) return pill('bad', 'Expired ' + day(t));
 return pill(d <= crit ? 'bad' : d <= warn ? 'warn' : 'ok', d + ' days · ' + day(t));
}
function table(heads, rows, empty, cls) {
 if (!rows.length) return h('p', {class: 'cm-empty muted', text: empty || 'Nothing to show.'});
 return h('div', {class: 'tablewrap'}, h('table', {class: 'cm-table ' + (cls || '')}, h('thead', {}, h('tr', {}, heads.map(x => h('th', {scope: 'col', text: x})))),
  h('tbody', {}, rows.map(r => { const tr = h('tr', r.attrs || {}); for (const v of (r.cells || r)) tr.append(h('td', {}, v instanceof Node ? v : (v === null || v === undefined || v === '' ? '—' : String(v)))); return tr; }))));
}
const kpi = (label, value, detail, level, href) => h(href ? 'a' : 'article', {class: 'card kpi cm-kpi', 'data-level': level, href}, h('div', {class: 'label', text: label}),
 h('div', {class: 'value', text: value}), h('div', {class: 'detail', text: detail}));
const btn = (text, fn, o = {}) => h('button', {type: 'button', class: 'button ' + (o.primary ? '' : 'secondary ') + 'cm-btn' + (o.danger ? ' cm-danger' : ''),
 text, title: o.title, 'data-hx-change': o.change === false ? null : true, disabled: o.disabled, onclick: fn});
const field = (label, input, hint) => h('label', {class: 'cm-field'}, h('span', {text: label}), input, hint ? h('small', {class: 'muted', text: hint}) : null);
const input = (o = {}) => h('input', Object.assign({type: 'text', autocomplete: 'off', spellcheck: 'false'}, o));
const select = (opts, value, o = {}) => h('select', o, opts.map(([v, t]) => { const e = h('option', {value: v, text: t}); if (String(v) === String(value)) e.selected = true; return e; }));
const DNS_FIELDS = {
 cloudflare: [['token', 'API token', 'Zone > DNS > Edit for the zone', true], ['zone', 'Zone (optional)', 'example.com; found from the name when empty']],
 digitalocean: [['token', 'Personal access token', 'Write scope', true], ['zone', 'Domain (optional)', 'example.com; found from the name when empty']],
 hetzner: [['token', 'API token', 'Hetzner Console › your project › Security › API tokens, Read & Write', true], ['zone', 'Zone (optional)', 'example.com; found from the name when empty']],
 desec: [['token', 'Token', 'deSEC › Token management', true], ['zone', 'Domain (optional)', 'example.com; found from the name when empty']],
 azure: [['tenant', 'Tenant ID', 'Microsoft Entra ID › Overview'], ['client_id', 'Application (client) ID', 'An app registration with the DNS Zone Contributor role on the zone'],
  ['client_secret', 'Client secret', '', true], ['subscription', 'Subscription ID'], ['resource_group', 'Resource group', 'The resource group of the DNS zone'],
  ['zone', 'Zone (optional)', 'example.com; found from the name when empty']],
 rfc2136: [['server', 'DNS server', 'The primary server: a name or an IP address'], ['port', 'Port (optional)', '53; updates go over TCP'],
  ['zone', 'Zone', 'example.com'], ['key_name', 'TSIG key name', 'As in the key file, such as acme-update'],
  ['algorithm', 'Algorithm (optional)', 'hmac-sha256 (default), hmac-sha384 or hmac-sha512'], ['secret', 'TSIG secret', 'The base64 secret from the key file', true]],
 route53: [['access_key', 'Access key ID', 'IAM user with route53:ChangeResourceRecordSets, GetChange, ListHostedZonesByName'], ['secret_key', 'Secret access key', '', true],
  ['hosted_zone', 'Hosted zone ID (optional)', 'Z0123456789ABCDEFGHIJ; found from the name when empty'], ['zone', 'Zone (optional)', 'example.com']],
 acmedns: [['url', 'acme-dns server URL', 'https://auth.example.com; leave the account empty to register a new one'], ['username', 'User name (optional)'],
  ['password', 'Password (optional)', '', true], ['subdomain', 'Subdomain (optional)'], ['fulldomain', 'Full domain (optional)', 'The CNAME target']],
 manual: []
};
const STATE = {new: ['muted', 'Not issued'], issuing: ['info', 'Issuing…'], deploying: ['info', 'Installing…'], issued: ['ok', 'Issued'], failed: ['bad', 'Failed'],
 waiting_dns: ['warn', 'Waiting for DNS'], waiting_csr: ['warn', 'Waiting for the CA'], waiting_approval: ['warn', 'Waiting for approval'], revoked: ['bad', 'Revoked']};
const CAS = () => O.directories.cas;
// the ACME CAs as one <select> with a group per kind (free, commercial, your own, testing)
function caSelect(value) {
 const e = h('select', {});
 for (const g of O.directories.groups) {
  const og = h('optgroup', {label: g.label});
  for (const [k, v] of Object.entries(CAS())) if (v.group === g.key) { const o = h('option', {value: k, text: v.label}); if (k === value) o.selected = true; og.append(o); }
  if (og.children.length) e.append(og);
 }
 return e;
}

// ----------------------------------------------------------------------------------------------------------- state
let O = null, INV = null, sel = null, D = null, form = null, prefill = null, msg = {}, busy = false, loading = false;
function say(where, text, bad) { msg[where] = {text: text || '', bad: !!bad}; const m = $('cm-msg-' + where); if (m) { m.textContent = text || ''; m.className = 'cm-msg' + (bad ? ' cm-bad' : ''); } }
const msgBox = where => h('div', {id: 'cm-msg-' + where, class: 'cm-msg' + (msg[where]?.bad ? ' cm-bad' : ''), role: 'status', text: msg[where]?.text || ''});
async function load(inv) {
 if (loading) return; loading = true;
 try {
  O = await call('overview', null, {get: true});
  if (inv || INV === null || ['cert-inventory', 'cert-scans', 'cert-expiry'].includes(page())) INV = (await call('inventory', null, {get: true})).inventory;
  if (sel !== null) { try { D = await call('cert?id=' + sel, null, {get: true}); } catch (e) { sel = D = null; } }
  say('top', O.disabled ? 'Certificate automation is turned off on this server (/etc/hxrmm/remote/certificates.disabled).' : '', O.disabled);
 } catch (e) { say('top', e.message, true); }
 finally { loading = false; }
 draw();
}
async function act(where, fn, okText) {
 if (busy) return; busy = true; say(where, 'Working…');
 try { const j = await fn(); say(where, (j && j.message) || okText || 'Done', !!(j && j.warning)); busy = false; await load(true); return j; }
 catch (e) { say(where, e.message, true); }
 finally { busy = false; }
}
function draw() {
 const p = page();
 if (!O || !PAGES.includes(p)) return;
 if (p === 'certificates') drawCerts();
 if (p === 'cert-expiry') drawExpiry();
 if (p === 'cert-inventory') drawInventory();
 if (p === 'cert-scans') drawScans();
 if (p === 'cert-setup') drawSetup();
}
const S = () => O.summary;
const devOpts = (platform, any) => [['', any || 'Choose a device…'], ...O.devices.filter(d => !platform || d.kind === platform).map(d => [d.name, d.name + ' (' + (d.kind === 'windows' ? 'Windows' : 'Linux') + ')'])];

// ------------------------------------------------------------------------------------------------- Certificates
function drawCerts() {
 const s = S();
 $('cm-kpis').replaceChildren(
  kpi('Managed certificates', String(s.managed), O.certs.filter(c => c.auto_renew).length + ' renew by themselves', s.managed ? 'healthy' : 'unknown'),
  kpi('Expiring soon', String(s.expiring), 'within ' + s.warn_days + ' days', s.expiring ? 'warning' : 'healthy', '#cert-expiry'),
  kpi('Renewal problems', String(s.failed), s.failed ? 'retried automatically' : 'none', s.failed ? 'critical' : 'healthy'),
  kpi('Waiting for you', String(s.waiting), 'DNS records or a CA answer', s.waiting ? 'warning' : 'healthy'),
  kpi('Installed', s.targets ? s.targets_ok + '/' + s.targets : '—', s.targets_failed ? s.targets_failed + ' failed' : 'places up to date', s.targets_failed ? 'warning' : 'healthy'),
  kpi('Found, not managed', String(s.unmanaged), s.discovered + ' discovered in all', s.unmanaged ? 'warning' : 'healthy', '#cert-inventory'));
 const q = ($('cm-search').value || '').trim().toLowerCase();
 const rows = O.certs.filter(c => !q || (c.name + ' ' + c.domains.join(' ') + ' ' + c.issuer).toLowerCase().includes(q)).map(c => {
  const st = STATE[c.state] || ['muted', c.state], t = c.targets || [];
  const okN = t.filter(x => x.result === 'ok' && x.deployed_sha256 === c.sha256).length, bad = t.filter(x => x.result === 'failed').length;
  return {attrs: {class: 'cm-row' + (sel === c.id ? ' cm-sel' : ''), tabindex: '0', onclick: () => open(c.id), onkeydown: e => { if (e.key === 'Enter') open(c.id); }},
   cells: [h('div', {}, h('b', {text: c.name}), h('small', {class: 'muted cm-sub', text: O.sources[c.source] || c.source})),
    h('div', {class: 'cm-names', text: c.domains.slice(0, 3).join(', ') + (c.domains.length > 3 ? ' +' + (c.domains.length - 3) : '')}),
    c.issuer ? (/(?:^|,)CN=([^,]+)/.exec(c.issuer) || [, c.issuer])[1] : '—', c.has_cert ? expiry(c.not_after, s.warn_days, s.crit_days) : pill('muted', 'Not issued'),
    c.auto_renew ? c.renew_days + ' days before' : (c.source === 'csr' || c.source === 'import' ? 'By hand' : 'Off'),
    t.length ? (bad ? pill('warn', okN + '/' + t.length + ' · ' + bad + ' failed') : pill(okN === t.length ? 'ok' : 'info', okN + '/' + t.length + ' places')) : '—',
    h('span', {title: c.message}, pill(st[0], st[1]))]};
 });
 $('cm-list').replaceChildren(table(['Certificate', 'Names', 'Issued by', 'Expires', 'Renews', 'Installed', 'State'], rows,
  q ? 'No certificate matches the filter.' : 'No managed certificates yet. Select New certificate to issue one from Let\'s Encrypt or the internal CA, or Import an existing one.'));
 for (const b of document.querySelectorAll('[data-cm-manage]')) b.hidden = !O.can_manage;
 drawForm();
 drawDetail();
}
function open(id) { sel = sel === id ? null : id; D = null; form = null; drawForm(); if (sel === null) { drawDetail(); return; } $('cm-detail').replaceChildren(h('p', {class: 'muted', text: 'Loading…'})); load(); }

// ---- new certificate and import forms
function newForm(pre) {
 form = 'new'; prefill = pre || null; sel = null; D = null; drawCerts();
 $('cm-form').scrollIntoView({behavior: 'smooth', block: 'start'});
}
function drawForm() {
 const box = $('cm-form');
 if (!form) { box.hidden = true; box.replaceChildren(); return; }
 box.hidden = false;
 if (form === 'import') return drawImport(box);
 const pre = prefill || {};
 const src = select([['acme', 'Public certificate (ACME: Let\'s Encrypt and others)'], ['ca', 'Internal CA (private names and addresses)'],
  ['adcs', 'Windows Server CA (Active Directory Certificate Services)'], ['csr', 'Commercial CA (make a CSR)']], pre.source || (O.accounts.length ? 'acme' : O.ca ? 'ca' : O.adcs.length ? 'adcs' : 'acme'));
 const name = input({value: pre.name || '', placeholder: 'www.example.com', maxlength: 64});
 const names = h('textarea', {rows: 3, spellcheck: 'false', placeholder: 'www.example.com\nexample.com', text: (pre.domains || []).join('\n')});
 const kt = select(Object.entries(O.key_types), 'ec256');
 const acct = select(O.accounts.map(a => [a.id, a.name + ' (' + (CAS()[a.preset]?.label || a.preset) + ')']), O.accounts[0]?.id);
 const wca = select(O.adcs.map(a => [a.id, a.name + ' (' + a.config + ')']), O.adcs[0]?.id);
 const tpl = input({maxlength: 64, placeholder: 'The CA\'s default', list: 'cm-tpl-list'}), tplList = h('datalist', {id: 'cm-tpl-list'});
 const tsync = () => { const a = O.adcs.find(x => String(x.id) === wca.value); tpl.placeholder = a ? a.template + ' (the default of this CA)' : ''; tplList.replaceChildren(...(a?.templates || []).map(t => h('option', {value: t}))); };
 wca.addEventListener('change', tsync); tsync();
 const how = select([...O.dns.map(d => ['dns:' + d.id, 'DNS: ' + d.name + ' (' + (O.dns_kinds[d.kind] || d.kind) + ')']), ...(O.dns.length ? [] : [['dns', 'DNS (DNS-01): add a DNS provider on the Setup page first']]),
  ['http', 'HTTP: a file on a device\'s web server']], O.dns[0] ? 'dns:' + O.dns[0].id : 'http');
 if (!O.dns.length) how.querySelector('option[value="dns"]').disabled = true;
 // With no DNS provider only HTTP-01 can be chosen, so say where DNS-01 (Cloudflare and the other provider APIs) is set up.
 const dnsHint = O.dns.length ? null : h('p', {class: 'cm-note'}, 'DNS validation (DNS-01) needs a DNS provider: ' + Object.entries(O.dns_kinds).filter(([k]) => k !== 'manual').map(([, v]) => v.split(' (')[0]).join(', ') + ', or TXT records you add by hand. ',
  O.can_manage ? h('a', {href: '#cert-setup', text: 'Add one on the Setup page'}) : 'An administrator adds one on the Setup page', ', then come back to this form.');
 const host = select(devOpts()), root = input({placeholder: '/var/www/html or C:\\inetpub\\wwwroot'});
 const validity = h('input', {type: 'number', min: 1, max: 825, value: 397});
 const renew = h('input', {type: 'number', min: 1, max: 120, value: O.settings.renew_days});
 const auto = h('input', {type: 'checkbox', checked: true});
 const notes = input({maxlength: 500, placeholder: 'Optional'});
 const http = h('div', {class: 'cm-grid'}, field('Device with the web server', host), field('Its web root', root, 'The CA fetches http://<name>/.well-known/acme-challenge/… from it'));
 const acme = h('div', {class: 'cm-grid'}, field('ACME account', acct, O.accounts.length ? '' : 'Add one on the Setup page first'), field('How the CA checks the names', how, 'DNS works for wildcards and for servers not reachable from the internet'));
 const ca = h('div', {class: 'cm-grid'}, field('Valid for (days)', validity, 'Up to 825; browsers accept private CAs for longer than 398'));
 const adcs = h('div', {class: 'cm-grid'}, field('Windows Server CA', wca, O.adcs.length ? 'The device next to it sends the request; the key stays on this server' : 'Add one on the Setup page first'),
  field('Certificate template', tpl, 'Its short name, such as WebServer. The template sets how long the certificate is valid'), tplList);
 const sync = () => { const v = src.value; acme.hidden = v !== 'acme'; if (dnsHint) dnsHint.hidden = v !== 'acme'; http.hidden = v !== 'acme' || how.value !== 'http'; ca.hidden = v !== 'ca'; adcs.hidden = v !== 'adcs'; renew.closest('label').hidden = v === 'csr'; };
 src.addEventListener('change', sync); how.addEventListener('change', sync);
 const target = pre.target ? h('p', {class: 'cm-note', text: 'After it is issued, it will be installed on ' + pre.target.host + ' (' + (O.targets[pre.target.kind]?.label || pre.target.kind) + ') in place of the certificate found there.'}) : null;
 const submit = async () => {
  const body = {source: src.value, name: name.value.trim() || names.value.trim().split(/\s+/)[0] || '', domains: names.value, key_type: kt.value,
   renew_days: +renew.value, auto_deploy: auto.checked, notes: notes.value};
  if (src.value === 'acme') {
   body.account = +acct.value;
   body.challenge = how.value === 'http' ? {type: 'http-01', host: host.value, webroot: root.value.trim()} : {type: 'dns-01', dns: +how.value.slice(4)};
  }
  if (src.value === 'ca') body.validity_days = +validity.value;
  if (src.value === 'adcs') body.challenge = {adcs: +wca.value, template: tpl.value.trim() || undefined};
  if (pre.target) body.issue_now = false;
  const j = await act('form', () => call('certs/create', body));
  if (j && j.id) {
   if (pre.target) {
    await act('form', () => call('targets/add', {id: j.id, host: pre.target.host, kind: pre.target.kind, options: pre.target.options || {}}));
    await act('form', () => call('certs/issue', {id: j.id}));
   }
   form = null; prefill = null; sel = j.id; load();
  }
 };
 box.replaceChildren(h('div', {class: 'cm-formhead'}, h('h2', {text: 'New certificate'}), btn('Close', () => { form = null; prefill = null; drawForm(); }, {change: false})),
  h('div', {class: 'cm-grid'}, field('Issued by', src), field('Name (shown here)', name), field('Names on the certificate', names, 'One per line. The first is the common name. *.example.com for a wildcard'),
   field('Key', kt, 'ECDSA P-256 suits most servers; RSA 2048 for old clients and some appliances')),
  acme, dnsHint, http, ca, adcs, h('div', {class: 'cm-grid'}, field('Renew when this many days are left', renew), field('Notes', notes)),
  h('label', {class: 'cm-check'}, auto, ' Install on its devices after every renewal'), target || '',
  h('div', {class: 'cm-actions'}, btn(src.value === 'csr' ? 'Create the CSR' : 'Create and issue', submit, {primary: true}), msgBox('form')));
 sync();
}
function drawImport(box) {
 const name = input({maxlength: 64, placeholder: 'Taken from the certificate when empty'});
 const mode = select([['pem', 'PEM text (certificate, chain and key)'], ['pfx', 'PFX / PKCS#12 file']], 'pem');
 const cert = h('textarea', {rows: 6, spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----\n… (the chain may follow)'});
 const key = h('textarea', {rows: 5, spellcheck: 'false', placeholder: '-----BEGIN PRIVATE KEY-----'});
 const file = h('input', {type: 'file', accept: '.pfx,.p12'}), pw = h('input', {type: 'password', autocomplete: 'new-password'});
 const pemBox = h('div', {class: 'cm-grid'}, field('Certificate and chain', cert), field('Private key', key, 'Stays encrypted on this server; only Export private keys can download it'));
 const pfxBox = h('div', {class: 'cm-grid'}, field('PFX file', file), field('PFX password', pw));
 const sync = () => { pemBox.hidden = mode.value !== 'pem'; pfxBox.hidden = mode.value !== 'pfx'; };
 mode.addEventListener('change', sync);
 const submit = async () => {
  const body = {name: name.value.trim() || undefined};
  if (mode.value === 'pem') { body.cert = cert.value; body.key = key.value; }
  else {
   const f = file.files[0]; if (!f) { say('form', 'Choose a PFX file', true); return; }
   const buf = new Uint8Array(await f.arrayBuffer()); let s = ''; for (let i = 0; i < buf.length; i++) s += String.fromCharCode(buf[i]);
   body.pfx = btoa(s); body.password = pw.value;
  }
  const j = await act('form', () => call('certs/import', body, {raw: true}));
  if (j && j.id) { form = null; sel = j.id; load(); }
 };
 box.replaceChildren(h('div', {class: 'cm-formhead'}, h('h2', {text: 'Import a certificate'}), btn('Close', () => { form = null; drawForm(); }, {change: false})),
  h('p', {class: 'muted', text: 'For certificates bought elsewhere or made by another tool. Imported certificates do not renew by themselves: you get an expiry warning, then import the new one on the certificate\'s page.'}),
  h('div', {class: 'cm-grid'}, field('Name (shown here)', name), field('Format', mode)), pemBox, pfxBox,
  h('div', {class: 'cm-actions'}, btn('Import', submit, {primary: true}), msgBox('form')));
 sync();
}

// ---- one certificate
function drawDetail() {
 const box = $('cm-detail');
 if (sel === null || !D) { if (sel === null) box.replaceChildren(); box.hidden = sel === null; return; }
 box.hidden = false;
 const c = D, s = S(), st = STATE[c.state] || ['muted', c.state];
 const facts = h('div', {class: 'cm-facts'}, ...[['State', pill(st[0], st[1])], ['Expires', c.has_cert ? expiry(c.not_after, s.warn_days, s.crit_days) : '—'],
  ['Issued by', c.issuer || '—'], ['Key', c.key_desc || O.key_types[c.key_type]], ['Serial', c.serial || '—'], ['SHA-256', c.sha256 ? c.sha256.match(/.{1,16}/g).join(' ') : '—'],
  ['Valid from', day(c.not_before)], ['Renews', c.auto_renew ? c.renew_days + ' days before it expires' : 'By hand'], ['Last issued', when(c.issued)],
  ['Validation', c.source === 'acme' ? (c.challenge.type === 'dns-01' ? 'DNS: ' + (O.dns.find(d => d.id === c.challenge.dns)?.name || '?') : 'HTTP: ' + c.challenge.host + ' ' + c.challenge.webroot) :
   c.source === 'adcs' ? (O.adcs.find(a => a.id === c.challenge.adcs)?.name || '?') + ', template ' + c.challenge.template : O.sources[c.source]],
  ['Names', c.domains.join(', ')], ['Notes', c.notes || '—']].map(([k, v]) => h('div', {}, h('span', {text: k}), v instanceof Node ? v : h('b', {text: v}))));
 const parts = [h('div', {class: 'cm-formhead'}, h('h2', {text: c.name}), btn('Close', () => open(c.id), {change: false})), facts];
 if (c.message) parts.push(h('p', {class: 'cm-note' + (c.state === 'failed' ? ' cm-bad' : ''), text: c.message}));
 if (c.state === 'waiting_dns' && c.waiting) {
  parts.push(h('div', {class: 'cm-wait'}, h('h3', {text: 'Add these TXT records at your DNS host'}),
   table(['Name', 'Type', 'Value'], c.waiting.map(r => [h('code', {text: r.name}), 'TXT', h('code', {class: 'cm-code', text: r.value})])),
   h('div', {class: 'cm-actions'}, btn('Continue', () => act('detail', () => call('certs/continue', {id: c.id})), {primary: true}),
    btn('Continue anyway', () => act('detail', () => call('certs/continue', {id: c.id, force: true})), {title: 'Skip the DNS check (when this server cannot query public DNS)'}))));
 }
 if (c.source === 'csr' && c.csr) {
  const ta = h('textarea', {rows: 6, spellcheck: 'false', placeholder: 'Paste the certificate the CA sent (PEM), with its chain'});
  parts.push(h('div', {class: 'cm-wait'}, h('h3', {text: 'Certificate signing request'}),
   h('p', {class: 'muted', text: 'Give this CSR to your certificate authority. The private key never left this server. When the CA sends the certificate, paste it below.'}),
   h('pre', {class: 'cm-pre', text: c.csr}),
   h('div', {class: 'cm-actions'}, btn('Copy CSR', () => navigator.clipboard?.writeText(c.csr), {change: false}), btn('Download CSR', async () => save(await call('download?fmt=csr&id=' + c.id, null, {get: true, blob: true})), {change: false})),
   field('Certificate from the CA', ta), h('div', {class: 'cm-actions'}, btn('Complete', () => act('detail', () => call('certs/complete', {id: c.id, cert: ta.value}, {raw: true})), {primary: true}))));
 }
 // actions
 const acts = [];
 if (O.can_manage && ['acme', 'ca', 'csr'].includes(c.source) && !c.revoked) acts.push(btn(c.has_cert ? (c.source === 'csr' ? 'New CSR' : 'Renew now') : (c.source === 'csr' ? 'Make the CSR' : 'Issue now'), () => act('detail', () => call('certs/issue', {id: c.id})), {primary: true, disabled: ['issuing', 'deploying'].includes(c.state)}));
 if (c.has_cert) for (const [f, t] of [['cert', 'Certificate'], ['fullchain', 'Full chain'], ['chain', 'Chain']]) acts.push(btn(t, async () => { try { save(await call('download?fmt=' + f + '&id=' + c.id, null, {get: true, blob: true})); } catch (e) { say('detail', e.message, true); } }, {change: false, title: 'Download (PEM, no private key)'}));
 if (c.has_cert && c.targets.length && O.can_deploy) acts.push(btn('Install everywhere', () => act('detail', () => call('certs/deploy', {id: c.id, hosts: [...new Set(c.targets.map(t => t.host))]}))));
 if (O.can_manage && c.has_cert && !c.revoked) acts.push(btn('Revoke…', () => { const r = prompt('Revoke ' + c.name + '? Reason: unspecified, keyCompromise, superseded or cessationOfOperation', 'superseded'); if (r) act('detail', () => call('certs/revoke', {id: c.id, reason: r.trim()})); }, {danger: true}));
 if (O.is_admin) acts.push(btn('Delete', () => { if (confirm('Delete ' + c.name + ' from HX RMM? Nothing is removed from devices.')) act('detail', async () => { const j = await call('certs/delete', {id: c.id}); sel = null; D = null; return j; }); }, {danger: true}));
 parts.push(h('div', {class: 'cm-actions'}, acts), msgBox('detail'));
 // export with key
 if (c.has_cert && O.can_keys) {
  const fmt = select([['pfx', 'PFX (AES-256, Windows Server 2019 and later)'], ['pfx-legacy', 'PFX (3DES, every Windows version)'], ['pem', 'PEM: key, certificate and chain'], ['key', 'PEM: private key only']], 'pfx');
  const pw = h('input', {type: 'password', autocomplete: 'new-password', placeholder: 'PFX password (8+ characters)'});
  parts.push(h('details', {class: 'cm-more'}, h('summary', {text: 'Export with the private key'}),
   h('p', {class: 'muted', text: 'Every export is written to the audit log first. Keep the file safe: anyone with it can impersonate these names.'}),
   h('div', {class: 'cm-inline'}, fmt, pw, btn('Export', async () => { say('detail', 'Exporting…'); try { save(await call('certs/export', {id: c.id, fmt: fmt.value, password: pw.value}, {blob: true})); say('detail', 'Exported (recorded in the audit log)'); } catch (e) { say('detail', e.message, true); } }))));
 }
 // settings
 if (O.can_manage) {
  const auto = h('input', {type: 'checkbox', checked: c.auto_renew, disabled: !['acme', 'ca'].includes(c.source)}), days = h('input', {type: 'number', min: 1, max: 120, value: c.renew_days});
  const dep = h('input', {type: 'checkbox', checked: c.auto_deploy}), names = h('textarea', {rows: 2, spellcheck: 'false', text: c.domains.join('\n'), disabled: c.source === 'import'});
  parts.push(h('details', {class: 'cm-more'}, h('summary', {text: 'Settings'}), h('div', {class: 'cm-grid'},
   h('label', {class: 'cm-check'}, auto, ' Renew by itself'), field('Renew when this many days are left', days), h('label', {class: 'cm-check'}, dep, ' Install on its devices after every renewal'),
   field('Names (used at the next renewal)', names)),
   h('div', {class: 'cm-actions'}, btn('Save', () => act('detail', () => call('certs/update', Object.assign({id: c.id, auto_renew: auto.checked, renew_days: +days.value, auto_deploy: dep.checked},
    c.source !== 'import' ? {domains: names.value} : {})), 'Saved')))));
 }
 // places
 parts.push(h('h3', {class: 'cm-h3', text: 'Installed on'}));
 parts.push(table(['Device', 'Where', 'Details', 'Last install', 'Result', ''], c.targets.map(t => [h('a', {href: '#device/' + encodeURIComponent(t.host) + '/agents', text: t.host}),
  O.targets[t.kind]?.label || t.kind, placeDetails(t), when(t.deployed || t.tried),
  t.result === 'ok' ? (t.deployed_sha256 === c.sha256 ? pill('ok', 'Current') : pill('warn', 'Older certificate')) : t.result === 'failed' ? h('span', {class: 'cm-bad', title: t.message, text: t.message.slice(0, 140)}) : pill('muted', 'Not yet'),
  h('div', {class: 'cm-inline'}, O.can_deploy && c.has_cert ? btn('Install now', () => act('detail', () => call('targets/deploy', {id: t.id, host: t.host}))) : null,
   O.can_manage ? btn('Remove', () => { if (confirm('Remove this place from the list? The device keeps its files.')) act('detail', () => call('targets/delete', {id: t.id})); }) : null)]),
  'Not installed anywhere yet. Add a place below, or find certificates on devices under Discovery and replace them.'));
 if (O.can_deploy) parts.push(placeForm(c));
 // history and found
 if (c.found?.length) parts.push(h('h3', {class: 'cm-h3', text: 'Seen on devices and scans'}), table(['Where', 'Location', 'Used for', 'Last seen'], c.found.map(f => [f.source === 'scan' ? 'SSL scan' : f.host, f.location, f.usage, ago(f.last_seen)])));
 parts.push(h('details', {class: 'cm-more'}, h('summary', {text: 'History (' + c.history.length + ')'}), table(['When', 'What', 'Who', 'Device', 'Details'], c.history.map(x => [when(x.at), x.event, x.actor, x.host, x.message]))));
 box.replaceChildren(...parts);
}
function placeDetails(t) {
 const o = t.options || {};
 if (t.kind === 'iis') return o.site + ' · ' + (o.ip || '*') + ':' + o.port + (o.hostname ? ' ' + o.hostname : '') + (o.sni ? ' (SNI)' : '');
 if (['rdp', 'store'].includes(t.kind)) return 'LocalMachine\\' + (o.store || 'My');
 return Object.entries(o).filter(([k]) => k.endsWith('_path')).map(([, v]) => v).join(', ') || (t.kind === 'proxmox' ? '/etc/pve/local/pveproxy-ssl.*' : t.kind === 'cockpit' ? '/etc/cockpit/ws-certs.d/50-hyperx.*' : '—');
}
function placeForm(c) {
 const host = select(devOpts());
 const kind = select([]);
 const box = h('div', {class: 'cm-grid'});
 const fields = {};
 const mk = (k, label, hint, ph) => (fields[k] = input({placeholder: ph || ''}), field(label, fields[k], hint));
 const sync = () => {
  const d = O.devices.find(x => x.name === host.value), plat = d ? d.kind : '';
  const keep = kind.value;
  kind.replaceChildren(...Object.entries(O.targets).filter(([, v]) => !plat || v.platform === plat).map(([k, v]) => { const e = h('option', {value: k, text: v.label}); if (k === keep) e.selected = true; return e; }));
  for (const k in fields) delete fields[k];
  const k = kind.value, slug = c.name.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-|-$/g, '') || 'site', base = '/etc/ssl/hxrmm/' + slug;
  const rows = [];
  if (['nginx', 'apache', 'lighttpd', 'postfix', 'dovecot'].includes(k)) rows.push(mk('cert_path', 'Certificate file (full chain)', 'The path the server\'s configuration names', base + '/fullchain.pem'), mk('key_path', 'Private key file', '', base + '/privkey.pem'));
  if (k === 'apache') rows.push(mk('chain_path', 'Chain file (optional)', 'Only for Apache before 2.4.8 (SSLCertificateChainFile)'));
  if (k === 'haproxy') rows.push(mk('combined_path', 'Combined PEM file', 'Certificate, chain and key in one file (the crt in bind)', base + '/combined.pem'));
  if (k === 'file') rows.push(mk('cert_path', 'Certificate'), mk('chain_path', 'Chain'), mk('fullchain_path', 'Full chain'), mk('key_path', 'Private key'), mk('combined_path', 'Combined (cert, chain, key)'), mk('pfx_path', 'PFX (Tomcat, Java)'));
  if (['file', 'nginx', 'apache', 'postfix', 'dovecot', 'lighttpd', 'haproxy'].includes(k)) rows.push(mk('group', 'Group that may read the key (optional)', 'For example ssl-cert'));
  if (k === 'file') rows.push(mk('reload', 'Service to reload (optional)', 'A systemd unit, for example tomcat10'));
  if (k === 'iis') rows.push(mk('site', 'IIS site', '', 'Default Web Site'), mk('hostname', 'Host name (optional)', 'For SNI', c.domains[0]), mk('port', 'Port', '', '443'), mk('ip', 'IP address', '* for all', '*'));
  if (k === 'winfile') rows.push(mk('pfx_path', 'PFX file', '', 'C:\\Certificates\\' + slug + '.pfx'), mk('cert_path', 'Certificate (PEM)'), mk('fullchain_path', 'Full chain (PEM)'), mk('key_path', 'Private key (PEM)'));
  if (['proxmox', 'cockpit'].includes(k)) rows.push(h('p', {class: 'muted', text: k === 'proxmox' ? 'Written to /etc/pve/local/pveproxy-ssl.pem and .key; pveproxy restarts.' : 'Written to /etc/cockpit/ws-certs.d/50-hyperx.cert and .key; Cockpit restarts.'}));
  if (k === 'rdp') rows.push(h('p', {class: 'muted', text: 'Imported into LocalMachine\\My and used by the Remote Desktop listener for new connections. RSA keys work with every client.'}));
  if (k === 'store') rows.push(h('p', {class: 'muted', text: 'Imported into LocalMachine\\My with the private key (not exportable), for Exchange, SQL Server, WinRM, ADFS and others.'}));
  box.replaceChildren(...rows);
 };
 host.addEventListener('change', sync); kind.addEventListener('change', sync); sync();
 const add = () => {
  const options = {};
  for (const [k, v] of Object.entries(fields)) if (v.value.trim()) options[k] = k === 'port' ? +v.value.trim() : v.value.trim();
  if (kind.value === 'iis') { options.sni = !!options.hostname; if (!options.port) options.port = 443; }
  return act('detail', () => call('targets/add', {id: c.id, host: host.value, kind: kind.value, options, deploy: true}));
 };
 return h('details', {class: 'cm-more'}, h('summary', {text: 'Add a place to install it'}), h('div', {class: 'cm-grid'}, field('Device', host), field('Where', kind)), box,
  h('div', {class: 'cm-actions'}, btn('Add and install', add, {primary: true})));
}

// ----------------------------------------------------------------------------------------------------- Expiry
function drawExpiry() {
 const s = S();
 const rows = [];
 const seen = new Set();
 for (const c of O.certs) if (c.has_cert && !c.revoked) { seen.add(c.sha256); rows.push({t: c.not_after, cells: [h('b', {text: c.name}), c.domains.slice(0, 3).join(', '), 'Managed · ' + (c.auto_renew ? 'renews by itself' : 'renew by hand'), expiry(c.not_after, s.warn_days, s.crit_days), h('a', {href: '#certificates', text: 'Open', onclick: () => { sel = c.id; }})]}); }
 const byCert = new Map();
 for (const i of INV || []) { if (seen.has(i.sha256)) continue; const x = byCert.get(i.sha256) || {i, where: []}; x.where.push(i.source === 'scan' ? i.location : i.host + ' ' + i.location); byCert.set(i.sha256, x); }
 for (const {i, where} of byCert.values()) rows.push({t: i.not_after, cells: [h('b', {text: (/(?:^|,)CN=([^,]+)/.exec(i.subject) || [, i.subject])[1] || '—'}), i.names.slice(0, 3).join(', '), 'Found: ' + where.slice(0, 2).join('; ') + (where.length > 2 ? ' +' + (where.length - 2) : ''), expiry(i.not_after, s.warn_days, s.crit_days),
  btn('Manage', () => manage(i), {title: 'Issue a managed certificate for these names and replace this one'})]});
 rows.sort((a, b) => (a.t || 0) - (b.t || 0));
 $('ce-all').replaceChildren(table(['Certificate', 'Names', 'Where', 'Expires', ''], rows.map(r => r.cells), 'Nothing yet. Issue certificates on Certificates, or find them with Discovery and SSL scans.'));
 $('ce-note').textContent = 'Warnings at ' + s.warn_days + ' and ' + s.crit_days + ' days (Settings > Warnings & thresholds) go to your notification channels once per certificate and level.';
}
function manage(i) {
 const names = (i.names || []).filter(n => !/^\d+\.\d+\.\d+\.\d+$/.test(n));
 const pre = {name: ((/(?:^|,)CN=([^,]+)/.exec(i.subject) || [, ''])[1] || names[0] || '').slice(0, 64).replace(/[^A-Za-z0-9 ._()-]/g, '-'), domains: names};
 const pub = names.length && names.every(n => /\.[a-z]{2,}$/.test(n) && !/\.(local|lan|internal|home|corp)$/.test(n));
 pre.source = pub && O.accounts.length ? 'acme' : O.ca ? 'ca' : 'acme';
 if (i.source === 'device' && O.targets[i.kind] && i.kind !== 'store') pre.target = {host: i.host, kind: i.kind, options: i.paths || {}};
 if (i.source === 'device' && i.kind === 'iis') pre.target = null;
 location.hash = '#certificates';
 setTimeout(() => newForm(pre), 50);
}

// -------------------------------------------------------------------------------------------------- Discovery
function drawInventory() {
 const s = S();
 const dev = (INV || []).filter(i => i.source === 'device');
 const hosts = new Set(dev.map(i => i.host));
 $('ci-kpis').replaceChildren(kpi('Certificates found', String(new Set(dev.map(i => i.sha256)).size), 'on ' + hosts.size + ' device' + (hosts.size === 1 ? '' : 's'), 'healthy'),
  kpi('Expired', String(new Set(dev.filter(i => daysLeft(i.not_after) < 0).map(i => i.sha256)).size), 'still installed', dev.some(i => daysLeft(i.not_after) < 0) ? 'critical' : 'healthy'),
  kpi('Expiring', String(new Set(dev.filter(i => { const d = daysLeft(i.not_after); return d >= 0 && d <= s.warn_days; }).map(i => i.sha256)).size), 'within ' + s.warn_days + ' days', 'warning'),
  kpi('Not managed', String(new Set(dev.filter(i => !i.managed).map(i => i.sha256)).size), 'select Manage to take over', 'unknown'),
  kpi('Weak or self-signed', String(new Set(dev.filter(i => i.problems.some(p => /Weak|Self-signed/.test(p[1]))).map(i => i.sha256)).size), 'keys, signatures, self-signed', 'warning'),
  kpi('Devices checked', String(Object.keys(O.discoveries).length), O.settings.auto_discover ? 'every ' + O.settings.discover_days + ' days by itself' : 'automatic discovery is off', 'healthy'));
 const pick = $('ci-host');
 if (pick.options.length !== O.devices.length + 1) { const v = pick.value; pick.replaceChildren(...devOpts(null, 'Discover on a device…').map(([v2, t]) => h('option', {value: v2, text: t}))); pick.value = v; }
 const f = $('ci-filter').value, q = ($('ci-search').value || '').trim().toLowerCase();
 const list = dev.filter(i => (!q || (i.host + ' ' + i.location + ' ' + i.subject + ' ' + i.names.join(' ') + ' ' + i.usage).toLowerCase().includes(q)) &&
  (f === 'all' || f === 'expired' && daysLeft(i.not_after) < 0 || f === 'expiring' && daysLeft(i.not_after) >= 0 && daysLeft(i.not_after) <= s.warn_days ||
   f === 'unmanaged' && !i.managed || f === 'problems' && i.problems.some(p => p[0] !== 'info')));
 $('ci-list').replaceChildren(table(['Certificate', 'Device', 'Where', 'Issuer', 'Expires', 'Key', 'Problems', ''], list.map(i => [
  h('div', {}, h('b', {text: (/(?:^|,)CN=([^,]+)/.exec(i.subject) || [, i.subject])[1] || '—'}), h('small', {class: 'muted cm-sub', text: i.names.slice(0, 4).join(', ')})),
  h('a', {href: '#device/' + encodeURIComponent(i.host) + '/agents', text: i.host}), h('div', {}, h('span', {text: (O.targets[i.kind]?.label || i.kind)}), h('small', {class: 'muted cm-sub', text: i.usage || i.location})),
  (/(?:^|,)CN=([^,]+)/.exec(i.issuer) || [, i.issuer])[1], expiry(i.not_after, s.warn_days, s.crit_days), i.key_desc,
  i.problems.filter(p => p[0] !== 'info').length ? h('div', {class: 'cm-probs'}, i.problems.filter(p => p[0] !== 'info').map(p => pill(p[0] === 'critical' ? 'bad' : 'warn', p[1]))) : pill('ok', 'OK'),
  i.managed ? h('a', {href: '#certificates', text: 'Managed: ' + i.managed.name, onclick: () => { sel = i.managed.id; }}) : (O.can_manage ? btn('Manage', () => manage(i)) : '—')]),
  dev.length ? 'No certificate matches.' : 'Nothing found yet. Choose a device and select Discover, or wait for automatic discovery.'));
 const ds = Object.entries(O.discoveries).filter(([, v]) => !v.ok);
 $('ci-note').textContent = ds.length ? 'Discovery failed on ' + ds.map(([k, v]) => k + ' (' + v.message + ')').slice(0, 5).join(', ') : '';
}

// --------------------------------------------------------------------------------------------------- SSL scans
function drawScans() {
 const s = S();
 const scans = (INV || []).filter(i => i.source === 'scan');
 $('cs-kpis').replaceChildren(kpi('Scan targets', String(O.endpoints.length), 'every ' + O.settings.scan_hours + ' hours', 'healthy'),
  kpi('TLS endpoints', String(scans.length), 'answered TLS', 'healthy'),
  kpi('Critical problems', String(scans.filter(i => i.problems.some(p => p[0] === 'critical')).length), 'expired, wrong name, weak', scans.some(i => i.problems.some(p => p[0] === 'critical')) ? 'critical' : 'healthy'),
  kpi('Old TLS versions', String(scans.filter(i => i.tls.protocols && (i.tls.protocols['TLSv1'] || i.tls.protocols['TLSv1.1'])).length), 'TLS 1.0 or 1.1 accepted', 'warning'),
  kpi('Not trusted', String(scans.filter(i => i.trusted === false).length), 'self-signed, private CA or incomplete chain', 'warning'),
  kpi('Expiring', String(scans.filter(i => { const d = daysLeft(i.not_after); return d !== null && d <= s.warn_days; }).length), 'within ' + s.warn_days + ' days', 'warning'));
 $('cs-targets').replaceChildren(table(['Target', 'Ports', 'Name (SNI)', 'Last scan', 'Result', ''], O.endpoints.map(e => [h('code', {text: e.target}), e.ports.join(', '), e.sni, ago(e.scanned), e.result,
  h('div', {class: 'cm-inline'}, O.can_manage ? btn('Scan now', () => act('scans', () => call('scan', {id: e.id}))) : null, O.can_manage ? btn('Remove', () => act('scans', () => call('endpoints/delete', {id: e.id}))) : null)]),
  'No scan targets yet. Add a host name, an address or a range below.'));
 const proto = t => { const p = t.protocols || {}; return h('div', {class: 'cm-probs cm-proto'}, ['TLSv1', 'TLSv1.1', 'TLSv1.2', 'TLSv1.3'].map(k => p[k] === null || p[k] === undefined ? null : pill(p[k] ? (k === 'TLSv1' || k === 'TLSv1.1' ? 'warn' : 'ok') : 'muted', k.replace('TLSv', '')))); };
 $('cs-list').replaceChildren(table(['Endpoint', 'Certificate', 'TLS', 'Cipher', 'Trusted', 'Expires', 'Problems'], scans.map(i => [h('code', {text: i.location}),
  h('div', {}, h('b', {text: (/(?:^|,)CN=([^,]+)/.exec(i.subject) || [, i.subject])[1] || '—'}), h('small', {class: 'muted cm-sub', text: (/(?:^|,)CN=([^,]+)/.exec(i.issuer) || [, i.issuer])[1]})),
  proto(i.tls), h('code', {class: 'cm-cipher', text: i.tls.cipher || '—'}), i.trusted === true ? pill('ok', 'Yes') : i.trusted === false ? pill('warn', 'No') : '—', expiry(i.not_after, s.warn_days, s.crit_days),
  i.problems.filter(p => p[0] !== 'info').length ? h('div', {class: 'cm-probs'}, i.problems.filter(p => p[0] !== 'info').map(p => pill(p[0] === 'critical' ? 'bad' : 'warn', p[1]))) : pill('ok', 'OK')]),
  'No results yet.'));
 for (const b of document.querySelectorAll('#cert-scans [data-cm-manage]')) b.hidden = !O.can_manage;
}

// ------------------------------------------------------------------------------------------------------ Setup
function drawSetup() {
 // ACME accounts
 const acc = $('cx-accounts');
 const ca = caSelect('letsencrypt');
 const name = input({maxlength: 64, placeholder: 'Shown in lists'}), email = input({type: 'email', placeholder: 'admin@example.com (expiry notices from the CA)'});
 const kid = input({placeholder: 'From the CA\'s dashboard'}), hmac = h('input', {type: 'password', autocomplete: 'off', placeholder: 'Base64url'});
 const url = input({placeholder: 'https://ca.example.com/acme/acme/directory'}), trust = h('textarea', {rows: 3, spellcheck: 'false', placeholder: 'Only for a private ACME CA: its root certificate (PEM)'});
 const agree = h('input', {type: 'checkbox'}), note = h('p', {class: 'muted cm-note'}), fixed = h('code', {class: 'cm-code'});
 const kidF = field('EAB key ID', kid), eab = h('div', {class: 'cm-grid'}, kidF, field('EAB HMAC key', hmac));
 const urlF = field('Directory URL', url), trustF = field('Trusted root (optional)', trust), custom = h('div', {class: 'cm-grid'}, urlF, trustF);
 const sync = () => {
  const d = CAS()[ca.value];
  eab.hidden = d.eab === 'none'; kidF.querySelector('span').textContent = d.eab === 'required' ? 'EAB key ID' : 'EAB key ID (if the CA gave you one)';
  custom.hidden = !d.own_url; trustF.hidden = d.group !== 'private'; url.placeholder = d.example || '';
  fixed.textContent = d.url; fixed.hidden = !d.url; note.textContent = d.note || ''; note.hidden = !d.note;
 };
 ca.addEventListener('change', sync);
 acc.replaceChildren(table(['Name', 'Certificate authority', 'E-mail', 'Status', 'Used by', ''], O.accounts.map(a => [h('b', {text: a.name}), CAS()[a.preset]?.label || a.directory, a.email, a.kid ? pill('ok', 'Registered') : pill('warn', a.status || 'Not registered'), a.used + ' certificate' + (a.used === 1 ? '' : 's'),
  O.can_manage ? btn('Delete', () => { if (confirm('Delete the account ' + a.name + '? (Its key is deleted here; the account stays at the CA.)')) act('setup', () => call('accounts/delete', {id: a.id})); }, {disabled: a.used > 0, title: a.used ? 'Certificates use it' : ''}) : '']),
  'No ACME account yet. Add Let\'s Encrypt below to issue free, publicly trusted certificates.'),
  O.can_manage ? h('details', {class: 'cm-more', open: !O.accounts.length}, h('summary', {text: 'Add an ACME account'}),
   h('div', {class: 'cm-grid'}, field('Certificate authority', ca, 'Grouped by kind; Other ACME server takes any RFC 8555 directory'), field('Name', name), field('E-mail', email)),
   fixed, note, eab, custom,
   h('label', {class: 'cm-check'}, agree, ' I agree to the certificate authority\'s terms of service (subscriber agreement)'),
   h('div', {class: 'cm-actions'}, btn('Register the account', () => act('setup', () => call('accounts/add', {preset: ca.value, name: name.value.trim() || undefined, email: email.value.trim(), eab_kid: kid.value.trim(),
    eab_hmac: hmac.value.trim(), directory: url.value.trim(), trust_pem: trust.value, agree: agree.checked}, {raw: true})), {primary: true}))) : null);
 sync();
 drawAdcs();
 // DNS providers
 const kind = select(Object.entries(O.dns_kinds), 'cloudflare'), dname = input({maxlength: 64});
 const fbox = h('div', {class: 'cm-grid'}), F = {};
 const fsync = () => { for (const k in F) delete F[k]; fbox.replaceChildren(...(DNS_FIELDS[kind.value] || []).map(([k, label, hint, secret]) => { F[k] = secret ? h('input', {type: 'password', autocomplete: 'off'}) : input(); return field(label, F[k], hint); }),
  kind.value === 'manual' ? h('p', {class: 'muted', text: 'Issuing waits and shows the TXT records to add. Certificates using it cannot renew by themselves.'}) : ''); };
 kind.addEventListener('change', fsync); fsync();
 $('cx-dns').replaceChildren(table(['Name', 'Provider', 'Last test', 'Used by', ''], O.dns.map(d => [h('b', {text: d.name}), O.dns_kinds[d.kind] || d.kind,
  d.tested ? h('span', {class: /^Failed/.test(d.test_result) ? 'cm-bad' : '', text: ago(d.tested) + ' · ' + d.test_result}) : '—', d.used + ' certificate' + (d.used === 1 ? '' : 's'),
  O.can_manage ? h('div', {class: 'cm-inline'}, btn('Test', () => act('setup', () => call('dns/test', {id: d.id}))), btn('Delete', () => { if (confirm('Delete ' + d.name + '?')) act('setup', () => call('dns/delete', {id: d.id})); }, {disabled: d.used > 0})) : '']),
  'No DNS provider yet. DNS validation needs one (or Manual).'),
  O.can_manage ? h('details', {class: 'cm-more', open: !O.dns.length}, h('summary', {text: 'Add a DNS provider'}), h('div', {class: 'cm-grid'}, field('Provider', kind), field('Name', dname)), fbox,
   h('div', {class: 'cm-actions'}, btn('Add and test', () => { const body = {kind: kind.value, name: dname.value.trim() || undefined}; for (const [k, v] of Object.entries(F)) if (v.value.trim()) body[k] = v.value.trim(); return act('setup', () => call('dns/add', body)); }, {primary: true}))) : null);
 // internal CA
 const cab = $('cx-ca');
 if (O.ca) {
  const c = O.ca, dev = select(devOpts());
  cab.replaceChildren(h('div', {class: 'cm-facts'}, ...[['Name', c.name], ['Subject', c.subject], ['Key', c.key], ['Valid until', day(c.not_after)], ['SHA-256', c.sha256.match(/.{1,16}/g).join(' ')],
   ['Certificates', c.issued + ' issued, ' + c.revoked + ' revoked']].map(([k, v]) => h('div', {}, h('span', {text: k}), h('b', {text: v})))),
  h('div', {class: 'cm-actions'}, btn('Download the CA certificate', async () => save(await call('download?fmt=ca', null, {get: true, blob: true})), {change: false}),
   btn('Download the CRL', async () => { try { save(await call('download?fmt=crl', null, {get: true, blob: true})); } catch (e) { say('setup', e.message, true); } }, {change: false}),
   O.is_admin ? btn('Delete the CA', () => { if (confirm('Delete the internal CA and its key? Certificates it issued stay valid until they expire.')) act('setup', () => call('ca/delete', {})); }, {danger: true, disabled: c.issued > 0}) : null),
  O.can_deploy ? h('div', {class: 'cm-inline'}, h('span', {class: 'muted', text: 'Trust it on a device:'}), dev, btn('Trust', () => act('setup', () => call('trust', {host: dev.value}))), btn('Remove', () => act('setup', () => call('trust', {host: dev.value, remove: true})))) : null,
  h('p', {class: 'muted', text: 'Computers trust certificates from the internal CA once they trust the CA itself: add it to devices here, or by group policy (Trusted Root Certification Authorities).'}));
 } else {
  const cn = input({value: 'HX RMM Internal CA', maxlength: 64}), org = input({maxlength: 64, placeholder: 'Optional'}), kt = select(Object.entries(O.key_types), 'ec384'), yrs = h('input', {type: 'number', min: 1, max: 30, value: 10});
  cab.replaceChildren(h('p', {class: 'muted', text: 'A private certificate authority for names the public CAs do not issue for: servers on your network (fs01.corp.example.com), short names, IP addresses, appliances. Its key stays encrypted on this server.'}),
   O.can_manage ? h('div', {}, h('div', {class: 'cm-grid'}, field('Name', cn), field('Organization', org), field('Key', kt), field('Valid for (years)', yrs)),
    h('div', {class: 'cm-actions'}, btn('Create the internal CA', () => act('setup', () => call('ca/create', {name: cn.value.trim(), organization: org.value.trim(), key_type: kt.value, years: +yrs.value})), {primary: true}))) : null);
 }
 // settings
 const st = O.settings, num = (k, lo, hi) => h('input', {type: 'number', min: lo, max: hi, value: st[k], 'data-k': k});
 const ad = h('input', {type: 'checkbox', checked: st.auto_discover}), res = input({value: st.resolvers.join(', ')});
 const nums = [['renew_days', 'Renew certificates this many days before they expire (default for new ones)', 1, 120], ['deploy_retry_minutes', 'Try a failed install again after (minutes)', 5, 1440],
  ['scan_hours', 'Scan SSL endpoints every (hours)', 1, 720], ['discover_days', 'Discover certificates on each device every (days)', 1, 90], ['discover_per_round', 'Devices per discovery round (every 5 minutes)', 1, 50],
  ['dns_wait', 'Wait for DNS records to spread (seconds)', 0, 600]].map(([k, l, lo, hi]) => [k, field(l, num(k, lo, hi))]);
 $('cx-settings').replaceChildren(h('div', {class: 'cm-grid'}, ...nums.map(x => x[1]), field('DNS resolvers to check TXT records', res, 'IP addresses; leave empty when this server cannot reach public DNS')),
  h('label', {class: 'cm-check'}, ad, ' Discover certificates on online devices by themselves'),
  O.can_manage ? h('div', {class: 'cm-actions'}, btn('Save settings', () => { const body = {auto_discover: ad.checked, resolvers: res.value}; for (const [k, f] of nums) body[k] = +f.querySelector('input').value; return act('setup', () => call('settings', body), 'Saved'); }, {primary: true})) : null);
}

// Windows Server CAs (Active Directory Certificate Services), reached through a domain-joined Windows device
function drawAdcs() {
 const box = $('cx-adcs');
 if (!box) return;
 const dev = select(devOpts('windows')), found = select([['', 'Select Find to list the CAs of the domain']]), config = input({placeholder: 'ca01.corp.example.com\\Example Issuing CA'});
 const tpl = input({value: 'WebServer', maxlength: 64, list: 'cx-tpl-list'}), tplList = h('datalist', {id: 'cx-tpl-list'}), name = input({maxlength: 64, placeholder: 'Taken from the CA when empty'});
 let cas = [];
 found.addEventListener('change', () => { const c = cas.find(x => x.config === found.value); if (!c) return; config.value = c.config; tplList.replaceChildren(...c.templates.map(t => h('option', {value: t}))); if (c.templates.length && !c.templates.includes(tpl.value)) tpl.value = c.templates.includes('WebServer') ? 'WebServer' : c.templates[0]; });
 const find = async () => {
  if (!dev.value) { say('setup', 'Choose a Windows device first', true); return; }
  const j = await act('setup', () => call('adcs/find', {host: dev.value}));
  if (!j) return;
  cas = j.cas || [];
  found.replaceChildren(...(cas.length ? cas.map(c => h('option', {value: c.config, text: c.config})) : [h('option', {value: '', text: 'No enterprise CA found; type it below'})]));
  found.dispatchEvent(new Event('change'));
 };
 box.replaceChildren(table(['Name', 'CA', 'Requests from', 'Default template', 'Last test', 'Used by', ''], O.adcs.map(a => [h('b', {text: a.name}), h('code', {text: a.config}), a.host, a.template,
  a.tested ? h('span', {class: /^Failed|NOT published/.test(a.test_result) ? 'cm-bad' : '', text: ago(a.tested) + ' · ' + a.test_result}) : '—', a.used + ' certificate' + (a.used === 1 ? '' : 's'),
  O.can_manage ? h('div', {class: 'cm-inline'}, btn('Test', () => act('setup', () => call('adcs/test', {id: a.id}))), btn('Delete', () => { if (confirm('Delete ' + a.name + '? Certificates it issued stay valid.')) act('setup', () => call('adcs/delete', {id: a.id})); }, {disabled: a.used > 0})) : '']),
  'No Windows Server CA yet. Add your Active Directory Certificate Services CA to issue certificates your domain already trusts.'),
  O.can_manage ? h('details', {class: 'cm-more', open: !O.adcs.length && !O.accounts.length}, h('summary', {text: 'Add a Windows Server CA'}),
   h('p', {class: 'muted', text: 'Requests are sent from a domain-joined Windows device with the HX agent (the CA server itself or any member server), as that device\'s computer account. Give the computer account (or Domain Computers) Enroll on the template, and set the template\'s subject name to Supply in the request. The private key never leaves this server.'}),
   h('div', {class: 'cm-grid'}, field('Send requests from', dev, 'A domain-joined Windows device that is online'), h('div', {class: 'cm-field'}, h('span', {text: 'Find the CAs of its domain'}), h('div', {class: 'cm-inline'}, found, btn('Find', find, {change: false})))),
   h('div', {class: 'cm-grid'}, field('CA', config, 'Host name\\CA name, as certutil shows it under Config'), field('Default template', tpl, 'The template\'s short name (not its display name)'), field('Name', name)), tplList,
   h('div', {class: 'cm-actions'}, btn('Add and test', () => act('setup', () => call('adcs/add', {host: dev.value, config: config.value.trim(), template: tpl.value.trim(), name: name.value.trim() || undefined})), {primary: true}))) : null);
}

// ------------------------------------------------------------------------------------------------------ wiring
function wire() {
 if (!$('cm-list') || wire.done) return; wire.done = true;
 $('cm-search').addEventListener('input', drawCerts);
 $('cm-new').addEventListener('click', () => newForm());
 $('cm-import').addEventListener('click', () => { form = 'import'; sel = null; D = null; drawCerts(); });
 for (const id of ['cm-refresh', 'ci-refresh', 'cs-refresh', 'ce-refresh']) $(id)?.addEventListener('click', () => load(true));
 $('ci-filter').addEventListener('change', drawInventory); $('ci-search').addEventListener('input', drawInventory);
 $('ci-discover').addEventListener('click', () => { const v = $('ci-host').value; if (!v) { say('inv', 'Choose a device', true); return; } act('inv', () => call('discover', {host: v})); });
 $('cs-add').addEventListener('click', () => act('scans', () => call('endpoints/add', {target: $('cs-target').value.trim(), ports: $('cs-ports').value.trim() || '443', sni: $('cs-sni').value.trim()})));
 $('cs-scanall').addEventListener('click', () => act('scans', () => call('scan', {})));
}
function route() { wire(); if (PAGES.includes(page())) { if (O) draw(); load(); } }
window.addEventListener('hashchange', () => setTimeout(route, 0));
setTimeout(route, 0);
setInterval(() => { if (document.hidden || !PAGES.includes(page())) return; if (O && (O.busy.length || O.certs.some(c => ['issuing', 'deploying'].includes(c.state)))) load(); }, 4000);
setInterval(() => { if (!document.hidden && PAGES.includes(page())) load(); }, 60000);
})();
