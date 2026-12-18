/* HX SESSION RECORDINGS 1.0: Security > Session recordings (#recordings).
 * Every remote desktop and terminal recording kept on the server, with its device, client, operator, length and size.
 * Administrators play a recording (the Remote player opens in a new tab), keep it for an audit (retention skips it and
 * it cannot be deleted until it is released), share it with the device's client in the client portal for a number of
 * days, and delete it. Everything goes through the Remote broker (/updates/remote/recordings), which allows it to
 * administrators only and writes every playback and change to the audit log. Recording itself is turned on and tuned
 * with hxremote-session on the server, never from the browser. */
(() => {
'use strict';
const API = '/updates/remote/';
const $ = id => document.getElementById(id);
function h(tag, attrs, ...kids) {
 const e = document.createElement(tag);
 for (const [k, v] of Object.entries(attrs || {})) {
  if (v === undefined || v === null || v === false) continue;
  if (k === 'text') e.textContent = v;
  else if (k === 'class') e.className = v;
  else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
  else if (k === 'value') e.value = v;
  else e.setAttribute(k, v === true ? '' : v);
 }
 for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
 return e;
}
async function call(path, body) {
 const r = await fetch(API + path, body === undefined ? {credentials: 'same-origin', cache: 'no-store'} :
  {method: 'POST', credentials: 'same-origin', cache: 'no-store', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body)});
 if (r.status === 401) { location.replace('/auth/'); throw Error('Signed out'); }
 const text = await r.text();
 let j = null;
 try { j = JSON.parse(text); } catch (e) { /* plain text error */ }
 if (!r.ok) throw Error((j && j.error) || (r.status === 403 ? (text && text.length < 200 ? text : 'Session recordings are for HyperX RMM administrators') : text && text.length < 200 ? text : 'Request failed (' + r.status + ')'));
 return j || {};
}
const ro = () => typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true;
const when = t => Number.isFinite(t) && t > 0 ? new Date(t * 1000).toLocaleString(undefined, {year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit'}) : '—';
const day = t => Number.isFinite(t) && t > 0 ? new Date(t * 1000).toLocaleDateString(undefined, {year: 'numeric', month: 'short', day: '2-digit'}) : '—';
const length = s => { if (s === null || s === undefined) return '—'; s = Math.max(0, Math.round(s)); const m = Math.floor(s / 60); return m >= 60 ? Math.floor(m / 60) + ' h ' + (m % 60) + ' min' : m ? m + ' min ' + (s % 60) + ' s' : s + ' s'; };
const size = b => { b = b || 0; return b >= 1073741824 ? (b / 1073741824).toFixed(1) + ' GB' : b >= 1048576 ? (b / 1048576).toFixed(1) + ' MB' : Math.max(1, Math.round(b / 1024)) + ' KB'; };
const KIND = {desktop: 'Remote desktop', terminal: 'Terminal'};
const pill = (level, text, title) => h('span', {class: 'rc-pill rc-' + level, text, title});
const btn = (text, fn, title, danger) => h('button', {type: 'button', class: 'button secondary rc-btn' + (danger ? ' rc-danger' : ''), text, title, onclick: fn, 'data-hx-change': true});

let rows = null, policy = null, busy = false, open = null, err = '';
function say(text, bad) { const m = $('rc-msg'); if (!m) return; m.textContent = text || ''; m.classList.toggle('rc-bad', !!bad); }

async function load() {
 if (location.hash !== '#recordings' || busy || !$('rc-body')) return;
 busy = true;
 try {
  const [r, p] = await Promise.all([call('recordings'), call('sessions/policy').catch(() => null)]);
  rows = r.recordings || []; policy = p; err = '';
 } catch (e) { rows = null; err = e.message; }
 finally { busy = false; }
 draw();
}

function clientOptions() {
 const sel = $('rc-client'), keep = sel.value, names = new Map();
 for (const r of rows || []) if (r.client_name) names.set(String(r.client), r.client_name);
 sel.replaceChildren(h('option', {value: '', text: 'All clients'}), ...[...names].sort((a, b) => a[1].localeCompare(b[1])).map(([v, t]) => h('option', {value: v, text: t})));
 sel.value = names.has(keep) ? keep : '';
}
function visible() {
 const q = $('rc-search').value.trim().toLowerCase(), kind = $('rc-kind').value, client = $('rc-client').value, show = $('rc-show').value;
 const days = Number($('rc-days').value), since = days ? Date.now() / 1000 - days * 86400 : 0;
 return (rows || []).filter(r => (!q || [r.host, r.operator, r.client_name, r.id].join(' ').toLowerCase().includes(q)) && (!kind || r.kind === kind) &&
  (!client || String(r.client) === client) && (r.start || 0) >= since &&
  (show === 'all' || show === 'kept' && r.kept || show === 'shared' && r.shared || show === 'live' && r.open));
}

function kpis() {
 const all = rows || [], total = all.reduce((a, r) => a + (r.bytes || 0), 0), rec = policy && policy.recording;
 const cap = rec ? rec.max_total_gb * 1073741824 : 0, kept = all.filter(r => r.kept), shared = all.filter(r => r.shared);
 const kpi = (label, value, detail, level) => h('article', {class: 'card kpi', 'data-level': level}, h('div', {class: 'label', text: label}), h('div', {class: 'value', text: value}), h('div', {class: 'detail', text: detail}));
 $('rc-kpis').replaceChildren(
  kpi('Recording', rec ? (rec.enabled ? 'On' : 'Off') : '—', rec ? (rec.enabled ? [rec.desktop && 'remote desktop', rec.terminal && 'terminals'].filter(Boolean).join(' and ') || 'nothing selected' : 'new sessions are not recorded') : 'policy unavailable', rec && rec.enabled ? 'healthy' : 'unknown'),
  kpi('Recordings kept', String(all.length), all.length ? 'oldest ' + day(Math.min(...all.map(r => r.start || Infinity))) : 'none yet', 'healthy'),
  kpi('Storage used', size(total), cap ? Math.round(total / cap * 100) + '% of ' + rec.max_total_gb + ' GB, oldest deleted first' : '', cap && total > cap * 0.9 ? 'warning' : 'healthy'),
  kpi('Kept for an audit', String(kept.length), 'never deleted by retention', 'healthy'),
  kpi('Shared with clients', String(shared.length), 'visible in the client portal', 'healthy'));
 const note = $('rc-note');
 if (!policy) { note.textContent = ''; return; }
 const c = policy.consent || {};
 note.replaceChildren(...[rec.enabled ? 'New sessions are recorded and kept ' + rec.retention_days + ' days (at most ' + rec.max_total_gb + ' GB in total, ' + rec.max_session_mb + ' MB per session). ' : 'Recording is off. ',
  'User consent: ' + ([c.windows_desktop && 'Windows remote desktop', c.linux_terminal && 'Linux terminal', c.windows_terminal && 'Windows PowerShell'].filter(Boolean).join(', ') || 'off') + '. Change these on the server with ',
  h('code', {text: rec.enabled ? 'sudo hxremote-session record retention 90' : 'sudo hxremote-session record on'}), ' (see ', h('code', {text: 'sudo hxremote-session status'}), ').',
  policy.valid === false ? h('b', {class: 'rc-bad', text: ' The policy file is invalid (' + policy.error + '): recording is off and consent is asked everywhere.'}) : null].filter(Boolean));
}

function status(r) {
 const out = [];
 if (r.open) out.push(pill('live', '● Recording now'));
 else if (r.result === 'interrupted') out.push(pill('warn', 'Interrupted', 'The Remote service restarted during the session'));
 if (r.truncated) out.push(pill('warn', 'Cut short', 'It reached the per-session size limit or the server could not write more'));
 if (r.kept) out.push(pill('ok', 'Kept', 'Kept by ' + (r.kept.by || 'an administrator') + (r.kept.at ? ' on ' + day(r.kept.at) : '') + (r.kept.reason ? ': ' + r.kept.reason : '')));
 if (r.shared) out.push(pill('share', 'Shared until ' + day(r.shared.expires), 'Shared with ' + (r.shared.client_name || 'the client') + ' by ' + (r.shared.shared_by || 'an administrator') + (r.shared.note ? ': ' + r.shared.note : '')));
 return out.length ? h('span', {class: 'rc-pills'}, ...out) : '—';
}
function actions(r) {
 const play = h('a', {class: 'button secondary rc-btn', href: API + 'player.html?id=' + encodeURIComponent(r.id), target: '_blank', rel: 'noopener', text: 'Play'});
 if (ro()) return h('span', {class: 'rc-actions'}, play);
 return h('span', {class: 'rc-actions'}, play,
  r.open ? null : btn(r.kept ? 'Release' : 'Keep', () => r.kept ? keep(r, false) : edit(r, 'keep'), r.kept ? 'Let retention delete it again' : 'Keep it for an audit: retention skips it and nobody can delete it until it is released'),
  r.open ? null : btn(r.shared ? 'Stop sharing' : 'Share', () => r.shared ? share(r, false) : edit(r, 'share'), r.shared ? 'Remove it from the client portal now' : 'Let the people at ' + (r.client_name || 'the client') + ' play it in the client portal'),
  r.open || r.kept ? null : btn('Delete', () => del(r), 'Delete the recording now', true));
}
function editor(r) {
 if (r.id !== (open && open.id)) return null;
 if (open.what === 'keep') {
  const reason = h('input', {type: 'text', maxlength: 300, placeholder: 'Why (ticket, audit or dispute), shown to other administrators'});
  setTimeout(() => reason.focus(), 0);
  return h('div', {class: 'rc-edit'}, h('b', {text: 'Keep this recording for an audit'}),
   h('p', {class: 'rc-sub', text: 'Retention will not delete it and it cannot be deleted until an administrator releases it. It still counts toward the storage limit.'}),
   h('div', {class: 'rc-form'}, h('label', {class: 'rc-wide'}, 'Reason', reason), h('div', {class: 'rc-buttons'}, btn('Keep', () => keep(r, true, reason.value.trim())), btn('Cancel', () => { open = null; draw(); }))));
 }
 const days = h('select', {}, ...[[7, '7 days'], [30, '30 days'], [90, '90 days'], [365, '1 year']].map(([v, t]) => h('option', {value: String(v), text: t})));
 days.value = '30';
 const note = h('input', {type: 'text', maxlength: 500, placeholder: 'Optional: what the session was for, shown to the client'});
 setTimeout(() => note.focus(), 0);
 return h('div', {class: 'rc-edit'}, h('b', {text: 'Share with ' + (r.client_name || 'the client') + ' in the client portal'}),
  h('p', {class: 'rc-sub', text: 'Portal accounts of ' + (r.client_name || 'this client') + ' can play it under Recordings until the date you choose, while ' + r.host + ' stays with them. A copy is kept for the portal; every playback is in the audit log.'}),
  h('div', {class: 'rc-form'}, h('label', {}, 'Available for', days), h('label', {class: 'rc-wide'}, 'Note', note),
   h('div', {class: 'rc-buttons'}, btn('Share', () => share(r, true, Number(days.value), note.value.trim())), btn('Cancel', () => { open = null; draw(); }))));
}
function edit(r, what) { open = {id: r.id, what}; draw(); }
async function act(text, path, body) {
 say(text + '…');
 try { await call('recordings/' + path, body); say(''); open = null; }
 catch (e) { say(e.message, true); }
 await load();
}
const keep = (r, on, reason) => act(on ? 'Keeping the recording' : 'Releasing the recording', r.id + '/keep', on ? {keep: true, reason: reason || ''} : {keep: false});
const share = (r, on, days, note) => act(on ? 'Copying the recording for the portal' : 'Removing it from the portal', r.id + '/share', on ? {share: true, days, note: note || ''} : {share: false});
function del(r) {
 if (!confirm('Delete the ' + (KIND[r.kind] || r.kind).toLowerCase() + ' recording of ' + r.host + ' from ' + when(r.start) + '? This cannot be undone' + (r.shared ? ', and the client loses access to it' : '') + '.')) return;
 act('Deleting the recording', r.id + '/delete', {});
}

function draw() {
 const body = $('rc-body'); if (!body) return;
 if (!rows) { $('rc-kpis').replaceChildren(); body.replaceChildren(h('p', {class: 'hd-empty muted', text: err || 'Loading…'})); return; }
 clientOptions(); kpis();
 const list = visible();
 $('rc-count').textContent = list.length + ' of ' + rows.length + ' recording' + (rows.length === 1 ? '' : 's') + ' · ' + size(list.reduce((a, r) => a + (r.bytes || 0), 0));
 if (!list.length) {
  body.replaceChildren(h('p', {class: 'hd-empty muted', text: rows.length ? 'No recording matches the filters.' : policy && policy.recording && policy.recording.enabled ? 'Nothing recorded yet. New remote desktop and terminal sessions appear here when they end.' : 'Nothing recorded yet. Turn recording on with sudo hxremote-session record on on the server; new sessions appear here.'}));
  return;
 }
 const tb = h('tbody');
 for (const r of list) {
  tb.append(h('tr', {}, h('td', {text: when(r.start)}), h('td', {}, h('a', {href: '#device/' + encodeURIComponent(r.host || '') + '/agents', text: r.host || '—'})),
   h('td', {text: r.client_name || '—'}), h('td', {text: KIND[r.kind] || r.kind || '—'}), h('td', {text: r.operator || '—'}),
   h('td', {text: length(r.duration)}), h('td', {text: size(r.bytes)}), h('td', {}, status(r)), h('td', {}, actions(r))));
  const e = editor(r);
  if (e) tb.append(h('tr', {class: 'rc-edit-row'}, h('td', {colspan: '9'}, e)));
 }
 body.replaceChildren(h('div', {class: 'hd-table-wrap'}, h('table', {class: 'hd-table rc-table'},
  h('thead', {}, h('tr', {}, ...['Started', 'Device', 'Client', 'Session', 'Operator', 'Length', 'Size', 'Status', ''].map(x => h('th', {scope: 'col', text: x})))), tb)));
}

for (const id of ['rc-search', 'rc-kind', 'rc-client', 'rc-show', 'rc-days']) if ($(id)) $(id).addEventListener(id === 'rc-search' ? 'input' : 'change', draw);
if ($('rc-refresh')) $('rc-refresh').addEventListener('click', load);
window.addEventListener('hashchange', () => setTimeout(load, 0));
setTimeout(load, 300);
setInterval(() => { if (!document.hidden && !open) load(); }, 60000);
})();
