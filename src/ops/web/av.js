/* HX ANTIVIRUS 1.0: HyperX Anti-Virus, the endpoint protection engine built into the Windows and Linux agents.
 *  - Security > HyperX Anti-Virus (#antivirus): detections to work, device protection with scan / isolate / release, the
 *    policy, and the signatures (built-in and custom rules, custom hashes, the allow list and hash feeds).
 *  - Device page, Security tab: the "HyperX Anti-Virus" card (#hd-av).
 * Data and changes go through HyperX Command (/updates/command/av/api/), which checks the role (HyperX Anti-Virus to
 * look, Anti-Virus response to act on a device, Manage HyperX Anti-Virus for the policy and signatures) and writes every
 * request to the audit log. A response action names a device and a detection, never a path: the agent looks the
 * detection up in its own records and checks the signed ticket again. */
(() => {
'use strict';
const API = '/updates/command/av/api/';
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
const when = t => Number.isFinite(t) && t > 0 ? new Date(t * 1000).toLocaleString(undefined, {year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit'}) : '—';
const ago = t => { if (!Number.isFinite(t) || t <= 0) return '—'; const s = Math.max(0, Date.now() / 1000 - t); return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 172800 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' days ago'; };
const ro = () => typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true;
const DEVICE = /^#device\/([A-Za-z0-9][A-Za-z0-9-]{0,63})\//;
const deviceName = () => { const m = DEVICE.exec(location.hash); return m ? m[1].toUpperCase() : null; };
const securityOpen = () => { const p = document.querySelector('#device [data-hd-panel="security"]'); return p && !p.hidden; };
const PLATFORM = {windows: 'Windows', linux: 'Linux', macos: 'macOS'};
const SEV = {critical: ['bad', 'Critical'], high: ['bad', 'High'], medium: ['warn', 'Medium'], low: ['muted', 'Low']};
const STATE = {new: ['bad', 'New'], in_progress: ['warn', 'In progress'], resolved: ['ok', 'Resolved'], false_positive: ['muted', 'False positive']};
const STATUS = {protected: ['ok', 'Protected'], partial: ['warn', 'Partly protected'], isolated: ['bad', 'Isolated'], error: ['bad', 'Engine problem'],
 stale: ['warn', 'Not reporting'], waiting: ['muted', 'Waiting for the agent'], off: ['muted', 'Not covered'], unsupported: ['muted', 'Not supported']};
const TYPE = {file: 'Malicious file', process: 'Malicious process', behavior: 'Suspicious behaviour', canary: 'Ransomware canary touched', exec: 'Execution blocked'};
const ACTION = {quarantined: 'Quarantined', blocked: 'Blocked', killed: 'Process ended', alerted: 'Alert only', deleted: 'Deleted', failed: 'Action failed', isolated: 'Device isolated'};
const OPS = {quarantine: 'Quarantine the file', restore: 'Restore the file', delete: 'Delete the file', kill: 'End the process'};

async function call(path, body, method) {
 const r = await fetch(API + path, method === 'GET' ? {credentials: 'same-origin', cache: 'no-store', headers: {'X-HX-AV': '1'}} :
  {method: 'POST', credentials: 'same-origin', cache: 'no-store', headers: {'Content-Type': 'application/json', 'X-HX-AV': '1'}, body: JSON.stringify(body || {})});
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (r.status === 401) { location.replace('/auth/'); throw Error('Signed out'); }
 if (!r.ok) throw Error(j.error || (r.status === 403 ? 'Not allowed for your role' : 'Request failed (' + r.status + ')'));
 return j;
}
const post = body => call('request', body);
const pill = (level, text) => h('span', {class: 'es-pill es-' + level, text});
const lvl = (map, k) => { const [l, t] = map[k] || ['muted', k || '—']; return pill(l, t); };
const button = (text, fn, title, danger) => h('button', {type: 'button', class: 'button secondary es-btn' + (danger ? ' es-danger' : ''), text, title, onclick: fn});
const change = node => node ? h('span', {'data-hx-change': true}, node) : null;
function table(heads, rows, empty) {
 if (!rows.length) return h('p', {class: 'hd-empty muted', text: empty || 'Nothing to show.'});
 return h('div', {class: 'hd-table-wrap'}, h('table', {class: 'hd-table'}, h('thead', {}, h('tr', {}, heads.map(x => h('th', {scope: 'col', text: x})))),
  h('tbody', {}, rows.map(r => h('tr', {}, r.map(v => h('td', {}, v instanceof Node ? v : (v === null || v === undefined || v === '' ? '—' : String(v)))))))));
}
const devLink = name => h('a', {href: '#device/' + encodeURIComponent(name) + '/agents', text: name, title: 'Open the device (its Security tab has the HyperX Anti-Virus card)'});
const what = d => d.name || d.rule || TYPE[d.type] || d.type;
const where = d => d.path || d.process || (d.cmdline ? d.cmdline.slice(0, 120) : '');

const notes = {};
function note(w, text, bad) {
 notes[w] = {text: text || '', bad: !!bad};
 const m = $(w === 'page' ? 'av-msg' : 'avc-msg');
 if (m) { m.textContent = text || ''; m.className = 'es-msg' + (bad ? ' es-bad' : ''); }
}

// Device actions become HyperX Command jobs: follow one until it ends and say how it went.
async function follow(w, job, label, done) {
 note(w, label + ' · sent to ' + job.host + '…');
 for (let i = 0; i < 90; i++) {
  await new Promise(r => setTimeout(r, 2000));
  let j;
  try { j = await call('job?id=' + encodeURIComponent(job.job), null, 'GET'); } catch (e) { note(w, e.message, true); return; }
  if (j.state === 'completed') {
   const r = j.result || {};
   const data = r.data || r;
   const bad = data && (data.ok === false || data.error);
   note(w, label + ' on ' + job.host + (bad ? ' failed: ' + (data.error || data.message || 'the device refused it') : ': done' + (data && data.message ? ' · ' + data.message : '')), !!bad);
   if (done) done(data);
   return;
  }
  if (j.state === 'failed' || j.state === 'unknown') {
   const r = j.result || {};
   note(w, label + ' on ' + job.host + ' failed: ' + ((r.data && r.data.error) || r.error || r.stage || j.state), true);
   return;
  }
  note(w, label + ' · ' + job.host + ' · ' + (j.state === 'queued' ? 'waiting for the device' : 'running') + '…');
 }
 note(w, label + ' on ' + job.host + ': no answer yet. The result shows in Command Center when it arrives.', true);
}
async function act(w, body, label, ask, after) {
 if (ask && !confirm(ask)) return;
 note(w, label + '…');
 try {
  const j = await post(body);
  if (j.job) { await follow(w, j, label, after); }
  else note(w, label + ': done');
 } catch (e) { note(w, e.message, true); }
 await reloadAll();
}
const scan = (w, host, type) => act(w, {action: 'scan', host, type}, (type === 'full' ? 'Full' : 'Quick') + ' scan of ' + host,
 type === 'full' ? 'Start a full scan of ' + host + '? It reads every local file at low priority and can take hours on a large disk.' : null);
const isolate = (w, host, on) => act(w, {action: 'isolate', host, on, confirm: true}, (on ? 'Isolate ' : 'Release ') + host,
 on ? 'Isolate ' + host + ' from the network?\n\nIt can then talk only to this HyperX RMM server (and DNS/DHCP). Everything else, file shares, the internet and other devices, is blocked until you release it. Use it on a device you believe is compromised.'
    : 'Release ' + host + ' from isolation? Its normal network access comes back at once.');
const respond = (w, host, d, op) => act(w, {action: 'respond', host, id: d.id, op, confirm: true}, OPS[op],
 OPS[op] + ' of this detection on ' + host + '?' + (op === 'delete' ? '\n\nThe file is deleted for good (from quarantine too). It cannot be restored.' : op === 'restore' ? '\n\nThe file goes back where it was and its SHA-256 is allowed on that device, so it is not quarantined again.' : ''));
const serverAct = (w, body, label, ask) => act(w, body, label, ask);

let lastReload = null;
async function reloadAll() { await Promise.all([page(true), loadCard()]); }

// ---------------------------------------------------------------------------------------------------- detection drawer
let open = null;   // {host, id, data}
async function openDetection(w, host, id) {
 open = {host, id, data: null, w};
 drawDetail();
 try { open.data = await call('detection?host=' + encodeURIComponent(host) + '&id=' + encodeURIComponent(id), null, 'GET'); }
 catch (e) { if (open) open.error = e.message; }
 drawDetail();
}
function detailBox(can, devRow) {
 if (!open) return null;
 const close = button('Close', () => { open = null; drawDetail(); });
 if (!open.data) return h('div', {class: 'panel av-detail'}, h('div', {class: 'av-detail-head'}, h('h2', {text: 'Detection'}), close), h('p', {class: 'hd-empty muted', text: open.error || 'Loading…'}));
 const d = open.data, w = open.w;
 const ready = devRow ? devRow.ready : false;
 const facts = [['Device', devLink(d.host)], ['When', when(d.at)], ['Type', TYPE[d.type] || d.type], ['Severity', lvl(SEV, d.severity)],
  ['Rule', d.rule], ['Name', d.name], ['File', d.path ? h('code', {text: d.path}) : ''], ['SHA-256', d.sha256 ? h('code', {class: 'av-hash', text: d.sha256}) : ''],
  ['Size', d.size ? d.size.toLocaleString() + ' bytes' : ''], ['Process', d.process ? d.process + (d.pid ? ' (PID ' + d.pid + ')' : '') : ''],
  ['Command line', d.cmdline ? h('code', {class: 'av-cmd', text: d.cmdline}) : ''], ['User', d.user], ['ATT&CK', d.technique ? h('a', {href: 'https://attack.mitre.org/techniques/' + d.technique.replace('.', '/') + '/', target: '_blank', rel: 'noopener noreferrer', text: d.technique}) : ''],
  ['Taken on the device', ACTION[d.action] || d.action], ['Details', d.detail], ['In quarantine', d.quarantined ? 'Yes' : 'No'], ['State', lvl(STATE, d.state)]]
  .filter(([, v]) => v !== '' && v !== null && v !== undefined);
 const resp = can.respond && !ro() ? [
  !d.quarantined && d.path ? change(button('Quarantine', () => respond(w, d.host, d, 'quarantine'), ready ? 'Move the file into the quarantine on the device, where it cannot run' : 'The device is not ready')) : null,
  d.quarantined ? change(button('Restore', () => respond(w, d.host, d, 'restore'), 'Put the file back and allow it on that device')) : null,
  d.path || d.quarantined ? change(button('Delete file', () => respond(w, d.host, d, 'delete'), 'Delete the file for good', true)) : null,
  d.pid ? change(button('End process', () => respond(w, d.host, d, 'kill'), 'End the process if it still runs (checked by its start time)', true)) : null] : [];
 const work = can.respond && !ro() ? [
  d.state === 'new' ? change(button('Take it', () => serverAct(w, {action: 'take', host: d.host, id: d.id}, 'Taken'))) : null,
  d.state !== 'resolved' ? change(button('Resolve', () => serverAct(w, {action: 'resolve', host: d.host, id: d.id}, 'Resolved'))) : null,
  d.state !== 'false_positive' ? change(button('False positive', () => {
   const allow = d.sha256 && confirm('Also allow this file (its SHA-256) on every device, so it is not detected again?\n\nOK: mark it a false positive and allow it.\nCancel: only mark it a false positive.');
   serverAct(w, {action: 'false_positive', host: d.host, id: d.id, allow: !!allow}, 'Marked a false positive');
  })) : null,
  d.state === 'resolved' || d.state === 'false_positive' ? change(button('Reopen', () => serverAct(w, {action: 'reopen', host: d.host, id: d.id}, 'Reopened'))) : null] : [];
 const text = h('input', {type: 'text', maxlength: 500, placeholder: 'Add a note to the history'});
 const noteForm = can.respond && !ro() ? h('form', {class: 'av-note', onsubmit: async e => { e.preventDefault(); if (!text.value.trim()) return;
  try { await post({action: 'note', host: d.host, id: d.id, text: text.value.trim()}); text.value = ''; await openDetection(w, d.host, d.id); } catch (x) { note(w, x.message, true); } }},
  text, h('button', {type: 'submit', class: 'button secondary es-btn', text: 'Add note'})) : null;
 return h('div', {class: 'panel av-detail', role: 'region', 'aria-label': 'Detection'},
  h('div', {class: 'av-detail-head'}, h('h2', {text: what(d)}), close),
  h('dl', {class: 'av-dl'}, facts.flatMap(([k, v]) => [h('dt', {text: k}), h('dd', {}, v instanceof Node ? v : String(v))])),
  resp.some(Boolean) ? h('div', {class: 'es-bar'}, h('span', {class: 'es-sub', text: 'On the device:'}), ...resp) : null,
  resp.some(Boolean) && !ready ? h('p', {class: 'es-note', text: (devRow && devRow.not_ready) || 'The device is not ready for actions now (offline, its command channel is not connected, or its agent does not have HyperX Anti-Virus yet).'}) : null,
  work.some(Boolean) ? h('div', {class: 'es-bar'}, h('span', {class: 'es-sub', text: 'Work it:'}), ...work) : null,
  h('h3', {class: 'es-h3', text: 'History'}),
  d.history && d.history.length ? h('ul', {class: 'av-history'}, d.history.map(x => h('li', {}, h('span', {class: 'es-sub', text: when(x.at) + ' · ' + x.by + ' · '}), x.text))) : h('p', {class: 'hd-empty muted', text: 'Nothing yet.'}),
  noteForm);
}
function drawDetail() {
 const pageBox = $('av-detail'), cardBox = $('avc-detail');
 if (pageBox) pageBox.replaceChildren(...(open && open.w === 'page' ? [detailBox(F ? F.can : {}, F ? (F.devices || []).find(x => x.host === open.host) : null)] : []));
 if (cardBox) cardBox.replaceChildren(...(open && open.w === 'card' && C ? [detailBox(C.can || {}, C)] : []));
}

// ------------------------------------------------------------------------------------------------------- device card
let C = null, host = null, seq = 0, lastErr = '', live = null;
async function loadCard() {
 if (!host || !$('hd-av')) return;
 const my = ++seq;
 try { const s = await call('device?host=' + encodeURIComponent(host), null, 'GET'); if (my === seq) { C = s; lastErr = ''; } }
 catch (e) { if (my === seq) { C = null; lastErr = e.message; } }
 if (my === seq) drawCard();
}
function engineStats(st, status, reported) {
 const yes = (v, on, off) => v ? pill('ok', on || 'On') : pill('muted', off || 'Off');
 return h('div', {class: 'hdx-stats'},
  h('div', {class: 'hdx-stat'}, h('span', {text: 'Protection'}), lvl(STATUS, status)),
  h('div', {class: 'hdx-stat'}, h('span', {text: 'Real-time'}), st.realtime ? pill('ok', st.block_exec ? 'On, blocks execution' : 'On') : pill('warn', 'Off')),
  h('div', {class: 'hdx-stat'}, h('span', {text: 'Behaviour'}), yes(st.behavior)),
  h('div', {class: 'hdx-stat'}, h('span', {text: 'Ransomware canaries'}), yes(st.canaries_on, st.canaries ? st.canaries + ' placed' : 'On')),
  h('div', {class: 'hdx-stat'}, h('span', {text: 'Signatures'}), h('b', {text: st.signatures ? (st.hashes || 0).toLocaleString() + ' hashes · ' + (st.rules || 0) + ' rules · ' + (st.behaviors || 0) + ' behaviours' : '—'})),
  h('div', {class: 'hdx-stat'}, h('span', {text: 'Last report'}), h('b', {text: ago(reported)})),
  h('div', {class: 'hdx-stat'}, h('span', {text: 'Last scan'}), h('b', {text: st.scan && st.scan.state === 'running' ? 'Running (' + (st.scan.files || 0).toLocaleString() + ' files)' :
   st.last_scan && st.last_scan.finished ? (st.last_scan.type === 'full' ? 'Full' : 'Quick') + ', ' + ago(st.last_scan.finished) + ' · ' + (st.last_scan.files || 0).toLocaleString() + ' files, ' + (st.last_scan.detections || 0) + ' found' : 'None yet'})));
}
function problems(st) {
 return ['engine_error', 'realtime_error', 'block_error', 'isolation_error'].filter(k => st[k]).map(k => h('p', {class: 'es-note es-bad', text: st[k]}));
}
function drawCard() {
 const box = $('hd-av');
 if (!box) return;
 const head = h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'HyperX Anti-Virus'}), h('p', {text: 'Malware protection built into the agent: real-time file and process checks, quarantine and network isolation'})),
  h('div', {class: 'es-head'}, h('span', {id: 'avc-msg', class: 'es-msg' + (notes.card && notes.card.bad ? ' es-bad' : ''), text: (notes.card || {}).text || ''})));
 const card = (...body) => box.replaceChildren(h('article', {class: 'panel hd-panel es-card av-card'}, head, ...body, h('div', {id: 'avc-detail'})));
 if (!C) return card(h('p', {class: 'hd-empty muted', text: lastErr || 'Loading…'}));
 const st = C.state || {};
 const can = C.can || {};
 const parts = [];
 if (C.status === 'unsupported') return card(h('p', {class: 'hd-empty muted', text: 'HyperX Anti-Virus runs on Windows and Linux devices.'}));
 if (C.status === 'off') parts.push(h('p', {class: 'es-note', text: C.policy_enabled ? 'This device is outside the policy (its platform or device group is not covered).' : 'HyperX Anti-Virus is off. Turn it on in Security > HyperX Anti-Virus > Policy.'}));
 if (C.status === 'isolated') parts.push(h('p', {class: 'es-note es-bad', text: 'This device is isolated from the network' + (st.isolated_at ? ' since ' + when(st.isolated_at) : '') + '. It can reach only this server until it is released.'}));
 parts.push(engineStats(st, C.status, C.reported), ...problems(st));
 if (can.respond && !ro()) {
  parts.push(h('div', {class: 'es-bar'},
   change(button('Quick scan', () => scan('card', host, 'quick'), C.ready ? 'Running processes, startup items and the places malware lands' : C.not_ready)),
   change(button('Full scan', () => scan('card', host, 'full'), C.ready ? 'Every local file, at low priority' : C.not_ready)),
   C.protected_host ? null : st.isolated ? change(button('Release from isolation', () => isolate('card', host, false))) : change(button('Isolate from the network', () => isolate('card', host, true), 'Cut the device off from everything but this server', true)),
   button(live ? 'Ask again' : 'Ask the device now', () => act('card', {action: 'live', host}, 'Live state', null, d => { live = d; drawCard(); }), 'The engine state straight from the device'),
   change(button('Fetch signatures now', () => act('card', {action: 'update', host}, 'Fetch policy and signatures'))),
   h('a', {href: '#antivirus', class: 'es-sub', text: 'All devices and the policy →'})));
  if (!C.ready && C.not_ready) parts.push(h('p', {class: 'es-note', text: C.not_ready}));
 }
 if (live) parts.push(h('p', {class: 'es-sub', text: 'From the device just now: engine ' + (live.running ? 'running' : 'not running') + (live.enabled ? '' : ', protection off for this device') + '.'}));
 const q = st.quarantine || [];
 const dets = C.detections || [];
 parts.push(h('h3', {class: 'es-h3', text: 'Detections'}), table(['When', 'Severity', 'What', 'Where', 'Taken', 'State', ''], dets.slice(0, 15).map(d => [when(d.at), lvl(SEV, d.severity), what(d), h('span', {class: 'av-where', title: where(d), text: where(d)}),
  (ACTION[d.action] || d.action) + (d.quarantined ? ' · in quarantine' : ''), lvl(STATE, d.state), button('Open', () => openDetection('card', host, d.id))]), 'No detections on this device.'));
 if (q.length) parts.push(h('h3', {class: 'es-h3', text: 'In quarantine on the device (' + q.length + ')'}), table(['Since', 'Was', 'Detection', 'SHA-256'], q.slice(0, 20).map(x => [when(x.at), x.path, x.name, h('code', {class: 'av-hash', text: x.sha256.slice(0, 16) + '…', title: x.sha256})])));
 if (C.history && C.history.length) parts.push(h('h3', {class: 'es-h3', text: 'Device history'}), h('ul', {class: 'av-history'}, C.history.slice(0, 10).map(x => h('li', {}, h('span', {class: 'es-sub', text: when(x.at) + ' · ' + x.by + ' · '}), x.text))));
 card(...parts);
 drawDetail();
}
function route() {
 const name = deviceName();
 if (!$('hd-av')) return;
 if (name !== host) { host = name; C = live = null; notes.card = null; if (open && open.w === 'card') open = null; seq++; if (host) drawCard(); }
 if (host && securityOpen() && !C) loadCard();
}
document.addEventListener('click', e => { if (e.target.closest('#device [data-hd-tab="security"]')) setTimeout(route, 0); });
window.addEventListener('hashchange', () => setTimeout(route, 0));
setTimeout(route, 0);

// ------------------------------------------------------------------------------------------------ HyperX Anti-Virus page
let F = null, fbusy = false, view = 'detections', editing = false;
async function page(force) {
 if (location.hash !== '#antivirus' || (fbusy && !force) || !$('av-body')) return;
 fbusy = true;
 try { F = await call('overview', null, 'GET'); }
 catch (e) { F = null; note('page', e.message, true); }
 finally { fbusy = false; }
 drawPage();
}
const kpi = (label, value, detail, level) => h('article', {class: 'card kpi', 'data-level': level}, h('div', {class: 'label', text: label}), h('div', {class: 'value', text: value}), h('div', {class: 'detail', text: detail}));
function drawPage() {
 const body = $('av-body'); if (!body || !F) return;
 const k = F.kpi, pol = F.policy;
 $('av-kpis').replaceChildren(
  kpi('Protection', pol.enabled ? k.protected + ' / ' + k.devices : 'Off', pol.enabled ? 'covered devices protected now' : 'turn it on in Policy', !pol.enabled ? 'unknown' : k.protected === k.devices ? 'healthy' : 'warning'),
  kpi('Open detections', String(k.open), k.critical ? k.critical + ' high or critical' : 'none high or critical', k.critical ? 'critical' : k.open ? 'warning' : 'healthy'),
  kpi('Isolated devices', String(k.isolated), k.isolated ? 'cut off until released' : 'none', k.isolated ? 'critical' : 'healthy'),
  kpi('Needs attention', String(k.attention), k.attention ? 'not reporting or partly protected' : 'every engine reports', k.attention ? 'warning' : 'healthy'));
 $('av-views').querySelectorAll('button').forEach(b => b.setAttribute('aria-pressed', String(b.dataset.view === view)));
 const draw = {detections: drawDetections, devices: drawDevices, policy: drawPolicy, signatures: drawSignatures}[view];
 if (view === 'policy' && editing && body.querySelector('form.av-policy-form')) return;
 body.replaceChildren(...draw().filter(Boolean));
 drawDetail();
}
function drawDetections() {
 const q = ($('av-search').value || '').trim().toLowerCase(), f = $('av-filter').value;
 const keep = d => (!q || [d.host, d.name, d.rule, d.path, d.process, d.sha256, d.cmdline].some(x => String(x || '').toLowerCase().includes(q))) &&
  (f === 'all' || (f === 'open' && (d.state === 'new' || d.state === 'in_progress')) || (f === 'high' && (d.severity === 'high' || d.severity === 'critical') && d.state !== 'resolved' && d.state !== 'false_positive') ||
   (f === 'quarantined' && d.quarantined) || (f === 'closed' && (d.state === 'resolved' || d.state === 'false_positive')));
 const rows = F.detections.filter(keep).map(d => [h('span', {title: when(d.at), text: ago(d.at)}), lvl(SEV, d.severity), devLink(d.host), h('span', {}, h('b', {text: what(d)}), h('div', {class: 'es-sub', text: TYPE[d.type] || d.type})),
  h('span', {class: 'av-where', title: where(d), text: where(d)}), (ACTION[d.action] || d.action) + (d.quarantined ? ' · in quarantine' : ''), lvl(STATE, d.state),
  h('span', {class: 'es-actions'}, button('Open', () => openDetection('page', d.host, d.id)))]);
 return [h('div', {id: 'av-detail'}), h('div', {class: 'panel av-list'}, table(['When', 'Severity', 'Device', 'Detection', 'File or process', 'Taken', 'State', ''], rows,
  q || f !== 'all' ? 'No detection matches the filter.' : F.policy.enabled ? 'No detections. Test with the EICAR file (Signatures) to see one.' : 'No detections yet. Turn protection on in Policy.'))];
}
function drawDevices() {
 const q = ($('av-search').value || '').trim().toLowerCase();
 const can = F.can, ok = F.command_available;
 const rows = F.devices.filter(d => !q || d.host.toLowerCase().includes(q)).map(d => {
  const st = d.state || {}, open = Object.values(d.open || {}).reduce((a, b) => a + b, 0);
  const acts = can.respond && !ro() && ok && d.covered && d.ready ? [
   change(button('Quick scan', () => scan('page', d.host, 'quick'))), change(button('Full scan', () => scan('page', d.host, 'full'))),
   d.protected_host ? null : st.isolated ? change(button('Release', () => isolate('page', d.host, false))) : change(button('Isolate', () => isolate('page', d.host, true), 'Cut the device off from everything but this server', true))] : [];
  return [devLink(d.host), PLATFORM[d.kind] || d.kind, lvl(STATUS, d.status), d.version || '—',
   st.signatures ? (st.hashes || 0).toLocaleString() + ' / ' + (st.rules || 0) + ' / ' + (st.behaviors || 0) : '—',
   open ? h('b', {class: d.open.critical || d.open.high ? 'es-bad' : '', text: String(open)}) : '0',
   st.last_scan && st.last_scan.finished ? ago(st.last_scan.finished) : '—', ago(d.reported), h('span', {class: 'es-actions'}, acts)];
 });
 return [!ok ? h('p', {class: 'es-note', text: 'Command execution is turned off or an update is running, so scans and isolation cannot be sent now (Command Center).'}) : null,
  h('div', {class: 'panel av-list'}, table(['Device', 'Platform', 'Protection', 'Agent', 'Hashes / rules / behaviours', 'Open', 'Last scan', 'Last report', ''], rows, q ? 'No device matches the filter.' : 'No devices yet. Enrolled devices appear here.')),
  h('p', {class: 'es-sub', text: 'Scans and isolation need the device online, with an agent that has HyperX Anti-Virus (agents update by themselves). Protected infrastructure hosts (Settings) are never isolated.'})];
}

// -------------------------------------------------------------------------------------------------------------- policy
const SCHED = {off: 'No scheduled scan', daily: 'Every day', weekly: 'Every week'};
const DAYS = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'];
function drawPolicy() {
 const p = F.policy, groups = new Map((F.groups || []).map(g => [g.id, g.name]));
 const yes = v => v ? 'On' : 'Off';
 const lines = [
  ['Protection', p.enabled ? 'On for ' + p.platforms.map(x => PLATFORM[x]).join(' and ') + ' devices' + (p.groups.length ? ' in ' + p.groups.map(g => groups.get(g) || 'group #' + g).join(', ') : '') : 'Off: agents do not run the engine'],
  ['Real-time file checks', yes(p.realtime) + (p.block_exec ? '; known-bad programs are blocked before they start (Linux)' : '')],
  ['Behaviour rules', yes(p.behavior) + (p.behavior && p.behavior_kill ? '; matching processes are ended where the rule says so' : '; alert only')],
  ['Found files', p.auto_quarantine ? 'Quarantined at once' : 'Reported only'],
  ['Ransomware canaries', yes(p.canaries) + (p.canaries && p.ransomware_isolate ? '; a touched canary isolates the device' : '')],
  ['Scheduled scan', p.schedule === 'off' ? SCHED.off : SCHED[p.schedule] + (p.schedule === 'weekly' ? ' on ' + DAYS[p.schedule_day] : '') + ' at ' + String(p.schedule_hour).padStart(2, '0') + ':00, ' + p.schedule_type],
  ['Largest file checked', p.max_file_mb + ' MB'],
  ['Watched on Linux', p.watch_linux.join(', ') || '—'], ['Watched on Windows', p.watch_windows.join(', ') || '—'],
  ['Excluded paths', p.exclude_paths.join(', ') || 'None'], ['Excluded programs', p.exclude_processes.join(', ') || 'None'],
  ['Isolation', 'Allows this server, DNS and DHCP' + (p.isolation_allow.length ? ', and ' + p.isolation_allow.join(', ') : '') + (p.isolation_failsafe_minutes ? '; released by the device after ' + p.isolation_failsafe_minutes + ' min without contact to this server' : '; no fail-safe release')],
  ['Notifications', p.notify === 'off' ? 'Off' : 'Detections of ' + p.notify + ' severity and above'],
  ['Kept for', p.retention_days + ' days (closed detections)']];
 return [h('div', {class: 'panel av-policy'}, h('div', {class: 'av-detail-head'}, h('h2', {text: 'Policy'}), F.can.manage && !ro() ? change(button('Edit policy', () => { editing = true; policyForm(); })) : null),
  h('dl', {class: 'av-dl'}, lines.flatMap(([k, v]) => [h('dt', {text: k}), h('dd', {text: v})])))];
}
function policyForm() {
 const body = $('av-body'), p = F.policy;
 const chk = v => h('input', {type: 'checkbox', checked: v});
 const num = (v, min, max) => h('input', {type: 'number', min, max, step: 1, value: String(v), required: true});
 const list = v => h('textarea', {rows: 3, spellcheck: 'false', value: v.join('\n')});
 const sel = (v, opts) => h('select', {}, Object.entries(opts).map(([k, t]) => h('option', {value: k, text: t, selected: String(v) === k})));
 const f = {enabled: chk(p.enabled), win: chk(p.platforms.includes('windows')), lin: chk(p.platforms.includes('linux')), realtime: chk(p.realtime), block_exec: chk(p.block_exec),
  behavior: chk(p.behavior), behavior_kill: chk(p.behavior_kill), auto_quarantine: chk(p.auto_quarantine), canaries: chk(p.canaries), ransomware_isolate: chk(p.ransomware_isolate),
  schedule: sel(p.schedule, SCHED), schedule_day: sel(p.schedule_day, Object.fromEntries(DAYS.map((d, i) => [String(i), d]))),
  schedule_hour: num(p.schedule_hour, 0, 23), schedule_type: sel(p.schedule_type, {quick: 'Quick scan', full: 'Full scan'}), max_file_mb: num(p.max_file_mb, 1, 1024),
  watch_linux: list(p.watch_linux), watch_windows: list(p.watch_windows), exclude_paths: list(p.exclude_paths), exclude_processes: list(p.exclude_processes),
  isolation_allow: list(p.isolation_allow), isolation_failsafe_minutes: num(p.isolation_failsafe_minutes, 0, 10080),
  notify: sel(p.notify, {low: 'Low and above', medium: 'Medium and above', high: 'High and critical', critical: 'Critical only', off: 'Off'}),
  retention_days: num(p.retention_days, 7, 3650), feed_max: num(p.feed_max, 0, 200000),
  groups: h('select', {multiple: true, size: Math.min(6, Math.max(3, (F.groups || []).length)), 'aria-label': 'Device groups'}, (F.groups || []).map(g => h('option', {value: String(g.id), text: g.name, selected: p.groups.includes(g.id)})))};
 const lines = t => t.value.split('\n').map(x => x.trim()).filter(Boolean);
 const err = h('p', {class: 'es-msg es-bad', role: 'status'});
 const lab = (text, input, wide) => h('label', {class: (wide ? 'es-wide ' : '') + (input.type === 'checkbox' ? 'av-check' : '')}, ...(input.type === 'checkbox' ? [input, text] : [text, input]));
 const form = h('form', {class: 'es-form av-policy-form', onsubmit: async e => {
  e.preventDefault();
  const pol = {enabled: f.enabled.checked, platforms: [f.win.checked && 'windows', f.lin.checked && 'linux'].filter(Boolean), groups: [...f.groups.selectedOptions].map(o => +o.value)};
  for (const k of ['realtime', 'block_exec', 'behavior', 'behavior_kill', 'auto_quarantine', 'canaries', 'ransomware_isolate']) pol[k] = f[k].checked;
  for (const k of ['schedule', 'schedule_type', 'notify']) pol[k] = f[k].value;
  for (const k of ['schedule_day', 'schedule_hour', 'max_file_mb', 'isolation_failsafe_minutes', 'retention_days', 'feed_max']) pol[k] = +f[k].value;
  for (const k of ['watch_linux', 'watch_windows', 'exclude_paths', 'exclude_processes', 'isolation_allow']) pol[k] = lines(f[k]);
  if (pol.enabled && !F.policy.enabled && !confirm('Turn HyperX Anti-Virus on? Every covered device starts the engine within a few minutes of its next check-in.')) return;
  if (pol.ransomware_isolate && !F.policy.ransomware_isolate && !confirm('Isolate a device automatically when one of its ransomware canary files is changed? The device keeps only its connection to this server until someone releases it.')) return;
  try { await post({action: 'policy', policy: pol}); editing = false; note('page', 'Policy saved; devices pick it up within five minutes'); await page(true); }
  catch (x) { err.textContent = x.message; }
 }},
  lab('Protection on', f.enabled, true),
  h('fieldset', {class: 'av-fs'}, h('legend', {text: 'Platforms'}), lab('Windows', f.win), lab('Linux', f.lin)),
  h('label', {}, 'Only these device groups (none selected: every device)', (F.groups || []).length ? f.groups : h('span', {class: 'es-sub', text: 'No device groups yet.'})),
  lab('Real-time file checks', f.realtime), lab('Block known-bad programs before they start (Linux, fanotify)', f.block_exec),
  lab('Behaviour rules', f.behavior), lab('End processes when a behaviour rule says so', f.behavior_kill),
  lab('Quarantine found files at once', f.auto_quarantine), lab('Ransomware canary files', f.canaries),
  lab('Isolate a device when a canary is changed', f.ransomware_isolate, true),
  h('label', {}, 'Scheduled scan', f.schedule), h('label', {}, 'Scan type', f.schedule_type), h('label', {}, 'Day (weekly)', f.schedule_day), h('label', {}, 'Hour (device time)', f.schedule_hour),
  h('label', {}, 'Largest file checked (MB)', f.max_file_mb), h('label', {}, 'Notify for', f.notify),
  h('label', {}, 'Folders watched on Linux (one per line)', f.watch_linux), h('label', {}, 'Folders watched on Windows (one per line)', f.watch_windows),
  h('label', {}, 'Excluded paths (one per line)', f.exclude_paths), h('label', {}, 'Excluded programs, such as backup.exe (one per line)', f.exclude_processes),
  h('label', {}, 'Also allowed while isolated: addresses or networks (one per line)', f.isolation_allow), h('label', {}, 'Release an isolated device after this many minutes without contact to this server (0 = never)', f.isolation_failsafe_minutes),
  h('label', {}, 'Keep closed detections (days)', f.retention_days), h('label', {}, 'Feed hashes sent to devices (most recent first)', f.feed_max),
  h('p', {class: 'es-wide es-note', text: 'The engine is in the Windows and Linux agents. Macs are not covered. Changes reach devices within five minutes; "Fetch signatures now" on a device card sends them at once.'}),
  h('div', {class: 'es-wide es-actions'}, h('button', {type: 'submit', class: 'button es-btn', text: 'Save policy'}), button('Cancel', () => { editing = false; drawPage(); }), err));
 body.replaceChildren(h('div', {class: 'panel av-policy'}, h('div', {class: 'av-detail-head'}, h('h2', {text: 'Policy'})), form));
}

// ---------------------------------------------------------------------------------------------------------- signatures
function drawSignatures() {
 const can = F.can.manage && !ro();
 const out = [];
 // The EICAR test: the safe, standard way to see a detection end to end.
 out.push(h('div', {class: 'panel av-section'}, h('h2', {text: 'Test the protection'}),
  h('p', {class: 'es-sub', text: 'Save this line as a text file (eicar.com or test.txt) in a watched folder on a protected device. It is the industry-standard harmless test file: the engine detects it within seconds and, with quarantine on, moves it away.'}),
  h('div', {class: 'es-bar'}, h('code', {class: 'av-eicar', text: F.eicar}), button('Copy', () => navigator.clipboard?.writeText(F.eicar).then(() => note('page', 'Copied')).catch(() => note('page', 'Copy it by hand', true))))));
 // Rules: built-in first, then custom.
 const ruleRows = F.builtin.map(r => [r.kind === 'content' ? 'File content' : 'Behaviour', h('span', {}, h('b', {text: r.name}), h('div', {class: 'es-sub', text: 'hx-' + r.id + (r.technique ? ' · ' + r.technique : '')})),
  r.platforms.map(x => PLATFORM[x]).join(', '), lvl(SEV, r.severity), 'Built in', r.enabled ? pill('ok', 'On') : pill('muted', 'Off'),
  can && r.id !== 'eicar-test' ? change(button(r.enabled ? 'Turn off' : 'Turn on', () => serverAct('page', {action: 'rule_switch', id: r.id, enabled: !r.enabled}, 'Rule ' + (r.enabled ? 'off' : 'on')))) : null])
  .concat(F.rules.map(r => [r.kind === 'content' ? 'File content' : 'Behaviour', h('span', {}, h('b', {text: r.name}), h('div', {class: 'es-sub', text: r.id + (r.technique ? ' · ' + r.technique : '')})),
   (r.platforms || [r.platform]).map(x => PLATFORM[x]).join(', '), lvl(SEV, r.severity), 'Custom · ' + r.by, r.enabled ? pill('ok', 'On') : pill('muted', 'Off'),
   can ? h('span', {class: 'es-actions'}, change(button('Edit', () => ruleForm(r))), change(button(r.enabled ? 'Turn off' : 'Turn on', () => serverAct('page', {action: 'rule_switch', id: r.id, enabled: !r.enabled}, 'Rule ' + (r.enabled ? 'off' : 'on')))),
    change(button('Delete', () => serverAct('page', {action: 'rule_delete', id: r.id}, 'Rule deleted', 'Delete the rule ' + r.id + '?'), null, true))) : null]));
 out.push(h('div', {class: 'panel av-section'}, h('div', {class: 'av-detail-head'}, h('h2', {text: 'Rules'}), can ? change(button('Add a rule', () => ruleForm(null))) : null),
  h('div', {id: 'av-rule-form'}), table(['Kind', 'Rule', 'Platforms', 'Severity', 'Source', 'State', ''], ruleRows)));
 // Custom hashes.
 const hashForm = can ? (() => {
  const list = h('textarea', {rows: 3, spellcheck: 'false', placeholder: 'One SHA-256 per line'}), name = h('input', {type: 'text', maxlength: 120, placeholder: 'Name, such as Emotet loader', required: true});
  const sev = h('select', {}, ['critical', 'high', 'medium', 'low'].map(s => h('option', {value: s, text: SEV[s][1], selected: s === 'high'})));
  const noteIn = h('input', {type: 'text', maxlength: 300, placeholder: 'Note (optional): where the hash came from'});
  return h('form', {class: 'es-form av-inline', onsubmit: async e => { e.preventDefault();
   const hashes = list.value.split(/\s+/).map(x => x.trim().toLowerCase()).filter(Boolean);
   try { const j = await post({action: 'hash_add', hashes, name: name.value.trim(), severity: sev.value, note: noteIn.value.trim()}); note('page', j.added + ' hash' + (j.added === 1 ? '' : 'es') + ' added'); list.value = ''; await page(true); }
   catch (x) { note('page', x.message, true); } }},
   h('label', {class: 'es-wide'}, 'Block these files', list), h('label', {}, 'Name', name), h('label', {}, 'Severity', sev), h('label', {}, 'Note', noteIn),
   h('div', {class: 'es-actions'}, change(h('button', {type: 'submit', class: 'button es-btn', text: 'Add hashes'}))));
 })() : null;
 out.push(h('div', {class: 'panel av-section'}, h('h2', {text: 'Blocked files (SHA-256)'}), hashForm,
  table(['SHA-256', 'Name', 'Severity', 'Added', ''], F.custom_hashes.map(x => [h('code', {class: 'av-hash', text: x.sha256}), x.name, lvl(SEV, x.severity), ago(x.at) + ' · ' + x.by,
   can ? change(button('Remove', () => serverAct('page', {action: 'hash_delete', sha256: x.sha256}, 'Hash removed'), null, true)) : null]), 'No custom hashes. Feeds and the built-in rules still apply.')));
 // Allow list.
 const allowForm = can ? (() => {
  const sha = h('input', {type: 'text', maxlength: 64, pattern: '[0-9a-fA-F]{64}', placeholder: 'SHA-256', required: true}), noteIn = h('input', {type: 'text', maxlength: 200, placeholder: 'Why it is safe'});
  return h('form', {class: 'es-form av-inline', onsubmit: async e => { e.preventDefault();
   try { await post({action: 'allow_add', sha256: sha.value.trim().toLowerCase(), note: noteIn.value.trim()}); sha.value = noteIn.value = ''; note('page', 'Allowed on every device'); await page(true); }
   catch (x) { note('page', x.message, true); } }},
   h('label', {}, 'Allow a file', sha), h('label', {}, 'Note', noteIn), h('div', {class: 'es-actions'}, change(h('button', {type: 'submit', class: 'button es-btn', text: 'Allow'}))));
 })() : null;
 out.push(h('div', {class: 'panel av-section'}, h('h2', {text: 'Allowed files'}), h('p', {class: 'es-sub', text: 'A file with an allowed SHA-256 is never detected by hash or content rule on any device. Behaviour rules still apply to what it runs.'}), allowForm,
  table(['SHA-256', 'Note', 'Added', ''], F.allow.map(x => [h('code', {class: 'av-hash', text: x.sha256}), x.note, ago(x.at) + ' · ' + x.by,
   can ? change(button('Remove', () => serverAct('page', {action: 'allow_delete', sha256: x.sha256}, 'Removed from the allow list'), null, true)) : null]), 'Nothing allowed.')));
 out.push(feedsBox());
 return out;
}
function ruleForm(r) {
 const box = $('av-rule-form'); if (!box) return;
 const kind = h('select', {disabled: !!r}, h('option', {value: 'content', text: 'File content (strings in a file)', selected: !r || r.kind === 'content'}), h('option', {value: 'behavior', text: 'Behaviour (a process command line)', selected: r && r.kind === 'behavior'}));
 const id = h('input', {type: 'text', maxlength: 48, pattern: '[a-z0-9][a-z0-9._-]{1,47}', value: r ? r.id : '', readonly: !!r, required: true, placeholder: 'webshell-acme'});
 const name = h('input', {type: 'text', maxlength: 120, value: r ? r.name : '', required: true});
 const sev = h('select', {}, ['critical', 'high', 'medium', 'low'].map(s => h('option', {value: s, text: SEV[s][1], selected: (r ? r.severity : 'high') === s})));
 const win = h('input', {type: 'checkbox', checked: !r || (r.platforms || [r.platform]).includes('windows')}), lin = h('input', {type: 'checkbox', checked: !r || (r.platforms || [r.platform]).includes('linux')});
 const strings = h('textarea', {rows: 4, spellcheck: 'false', value: r && r.strings ? r.strings.map(s => s.h ? 'hex: ' + s.h.replace(/(..)/g, '$1 ').trim() : s.t + (s.i ? '  /i' : '') + (s.w ? '  /w' : '')).join('\n') : '',
  placeholder: 'One string per line. End a line with /i to ignore case, /w for UTF-16 text; start it with hex: for bytes, such as hex: 4d 5a 90 00'});
 const min = h('input', {type: 'number', min: 1, max: 20, value: r && r.min ? r.min : 1});
 const ext = h('input', {type: 'text', value: r && r.ext ? r.ext.join(' ') : '', placeholder: '.php .phtml (empty: every file)'});
 const maxkb = h('input', {type: 'number', min: 1, max: 1048576, value: r && r.max_kb ? r.max_kb : '', placeholder: 'any size'});
 const pattern = h('input', {type: 'text', maxlength: 600, value: r && r.pattern ? r.pattern : '', placeholder: '(?i)rclone(\\.exe)?\\s+(copy|sync)\\b'});
 const kill = h('input', {type: 'checkbox', checked: r && r.kill});
 const tech = h('input', {type: 'text', maxlength: 9, value: r && r.technique ? r.technique : '', placeholder: 'T1567.002'});
 const contentPart = h('div', {class: 'es-wide av-sub'}, h('label', {}, 'Strings', strings), h('label', {}, 'Matches needed', min), h('label', {}, 'Only files ending in', ext), h('label', {}, 'Largest file (KB)', maxkb));
 const behaviorPart = h('div', {class: 'es-wide av-sub'}, h('label', {}, 'Regular expression on the command line', pattern), h('label', {}, 'MITRE ATT&CK technique', tech), h('label', {class: 'av-check'}, kill, 'End the process when it matches (Administrators only)'));
 const sync = () => { const b = kind.value === 'behavior'; contentPart.hidden = b; behaviorPart.hidden = !b; };
 kind.addEventListener('change', sync);
 const err = h('p', {class: 'es-msg es-bad', role: 'status'});
 const form = h('form', {class: 'es-form av-rule', onsubmit: async e => {
  e.preventDefault();
  const platforms = [win.checked && 'windows', lin.checked && 'linux'].filter(Boolean);
  const rule = {kind: kind.value, id: id.value.trim(), name: name.value.trim(), severity: sev.value};
  if (kind.value === 'behavior') {
   if (platforms.length !== 1) { err.textContent = 'A behaviour rule is for Windows or for Linux: tick one.'; return; }
   Object.assign(rule, {platform: platforms[0], pattern: pattern.value, kill: kill.checked, technique: tech.value.trim()});
  } else {
   const s = strings.value.split('\n').map(x => x.replace(/\s+$/, '')).filter(Boolean).map(x => {
    if (/^hex:/i.test(x)) return {h: x.slice(4).replace(/\s+/g, '').toLowerCase()};
    const o = {}; let t = x;
    for (;;) { const m = /\s+\/(i|w)$/.exec(t); if (!m) break; o[m[1]] = true; t = t.slice(0, m.index); }
    return Object.assign({t}, o);
   });
   Object.assign(rule, {platforms, strings: s, min: +min.value || 1, ext: ext.value.split(/[\s,]+/).filter(Boolean)});
   if (maxkb.value) rule.max_kb = +maxkb.value;
  }
  try { await post({action: 'rule_save', rule, enabled: r ? r.enabled : true}); note('page', 'Rule saved; devices pick it up within five minutes'); box.replaceChildren(); await page(true); }
  catch (x) { err.textContent = x.message; }
 }},
  h('label', {}, 'Kind', kind), h('label', {}, 'Id', id), h('label', {}, 'Name', name), h('label', {}, 'Severity', sev),
  h('fieldset', {class: 'av-fs es-wide'}, h('legend', {text: 'Platforms'}), h('label', {class: 'av-check'}, win, 'Windows'), h('label', {class: 'av-check'}, lin, 'Linux')),
  contentPart, behaviorPart,
  h('div', {class: 'es-wide es-actions'}, h('button', {type: 'submit', class: 'button es-btn', text: 'Save rule'}), button('Cancel', () => box.replaceChildren()), err));
 sync();
 box.replaceChildren(form);
 id.focus();
}
function feedsBox() {
 const admin = F.can.admin && !ro();
 const rows = F.feeds.map(f => [h('b', {text: f.name}), admin ? h('code', {class: 'av-where', text: f.url || ''}) : '(Administrators only)', f.enabled ? pill('ok', 'On') : pill('muted', 'Off'),
  'Every ' + f.hours + ' h', (f.hashes || 0).toLocaleString(), f.state && f.state.at ? ago(f.state.at) + (f.state.error ? ' · ' : '') : '—',
  f.state && f.state.error ? h('span', {class: 'es-bad', text: f.state.error}) : '']);
 return h('div', {class: 'panel av-section'}, h('div', {class: 'av-detail-head'}, h('h2', {text: 'Hash feeds'}),
  h('span', {class: 'es-actions'}, admin ? change(button('Edit feeds', () => feedsForm())) : null, F.can.manage && !ro() && F.feeds.length ? change(button('Refresh now', () => serverAct('page', {action: 'feeds_refresh'}, 'Feeds are being refreshed'))) : null)),
  h('p', {class: 'es-sub', text: 'Lists of known-bad SHA-256 hashes fetched over HTTPS by this server, one hash per line or CSV with the hash in the first column. Abuse.ch MalwareBazaar exports are a good free start. The newest hashes, up to the policy limit, go to every device.'}),
  h('div', {id: 'av-feeds-form'}), table(['Name', 'Address', 'State', 'Refresh', 'Hashes', 'Last fetched', ''], rows, 'No feeds. Add one with Edit feeds.'));
}
function feedsForm() {
 const box = $('av-feeds-form'); if (!box) return;
 const rows = F.feeds.map(f => Object.assign({}, f, {header_value: ''}));
 const list = h('div', {class: 'av-feeds'});
 const draw = () => list.replaceChildren(...rows.map((f, i) => h('div', {class: 'av-feed'},
  h('label', {}, 'Name', h('input', {type: 'text', maxlength: 40, value: f.name, required: true, oninput: e => f.name = e.target.value})),
  h('label', {class: 'av-url'}, 'HTTPS address', h('input', {type: 'url', maxlength: 500, value: f.url || '', required: true, placeholder: 'https://feeds.example.com/sha256.txt', oninput: e => f.url = e.target.value})),
  h('label', {}, 'Severity', h('select', {onchange: e => f.severity = e.target.value}, ['critical', 'high', 'medium', 'low'].map(s => h('option', {value: s, text: SEV[s][1], selected: (f.severity || 'high') === s})))),
  h('label', {}, 'Every (hours)', h('input', {type: 'number', min: 1, max: 168, value: f.hours || 6, oninput: e => f.hours = +e.target.value})),
  h('label', {}, 'Header name (API key, optional)', h('input', {type: 'text', maxlength: 60, value: f.header_name || '', oninput: e => f.header_name = e.target.value})),
  h('label', {}, 'Header value', h('input', {type: 'password', autocomplete: 'off', maxlength: 500, value: '', placeholder: f.header_set ? '(kept; type to replace)' : '', oninput: e => f.header_value = e.target.value})),
  h('label', {class: 'av-check'}, h('input', {type: 'checkbox', checked: f.enabled !== false, onchange: e => f.enabled = e.target.checked}), 'On'),
  button('Remove', () => { rows.splice(i, 1); draw(); }, null, true))));
 draw();
 const err = h('p', {class: 'es-msg es-bad', role: 'status'});
 box.replaceChildren(h('form', {class: 'es-form av-feeds-form', onsubmit: async e => { e.preventDefault();
  const feeds = rows.map(f => ({name: (f.name || '').trim(), url: (f.url || '').trim(), enabled: f.enabled !== false, severity: f.severity || 'high', hours: f.hours || 6,
   header_name: (f.header_name || '').trim(), header_value: f.header_value || '', keep_header: !f.header_value && !!f.header_set}));
  try { await post({action: 'feeds', feeds}); note('page', 'Feeds saved'); box.replaceChildren(); await page(true); }
  catch (x) { err.textContent = x.message; } }},
  list, h('div', {class: 'es-wide es-actions'}, button('Add a feed', () => { rows.push({name: '', url: '', enabled: true, severity: 'high', hours: 6}); draw(); }),
   h('button', {type: 'submit', class: 'button es-btn', text: 'Save feeds'}), button('Cancel', () => box.replaceChildren()), err)));
}

function setView(v) { view = v; editing = false; if ($('av-filter')) $('av-filter').hidden = v !== 'detections'; if ($('av-search')) $('av-search').hidden = v !== 'detections' && v !== 'devices'; drawPage(); }
if ($('av-views')) $('av-views').addEventListener('click', e => { const b = e.target.closest('button[data-view]'); if (b) setView(b.dataset.view); });
if ($('av-search')) $('av-search').addEventListener('input', drawPage);
if ($('av-filter')) $('av-filter').addEventListener('change', drawPage);
if ($('av-refresh')) $('av-refresh').addEventListener('click', () => { note('page', ''); page(true); });
window.addEventListener('hashchange', () => setTimeout(page, 0));
setTimeout(page, 300);
setInterval(() => { if (!document.hidden && !editing && !document.querySelector('#av-rule-form form, #av-feeds-form form')) { page(); if (host && securityOpen()) loadCard(); } }, 30000);
})();
