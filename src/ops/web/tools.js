/* HX DEVICE TOOLS 1.0.0: the device page's Tools tab. Files, services, processes, event logs, the registry (Windows)
 * and scheduled tasks on one device, without opening a remote session. Data and changes go through the Remote broker
 * (/updates/remote/tools/api/), which checks the role (Remote tools to look, Change with remote tools to change, with
 * four-eyes approval when the role asks for it) and writes every request to the audit log. Everything from the device
 * is shown as text, never as HTML. */
(() => {
'use strict';
const API = '/updates/remote/tools/api/';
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
const when = t => Number.isFinite(t) && t > 0 ? new Date(t * 1000).toLocaleString(undefined, {year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit'}) : '—';
const size = n => !Number.isFinite(n) ? '' : n < 1024 ? n + ' B' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : n < 1073741824 ? (n / 1048576).toFixed(1) + ' MB' : (n / 1073741824).toFixed(2) + ' GB';
const deviceName = () => { const m = /^#device\/([A-Za-z0-9][A-Za-z0-9-]{0,63})\//.exec(location.hash); return m ? m[1].toUpperCase() : null; };
const panel = () => document.querySelector('#device [data-hd-panel="tools"]');

let S = null, host = null, tool = null, busy = false, seq = 0;
const view = {};   // per tool: the last answer and the controls' values

async function post(t, body) {
 const r = await fetch(API + t, {method: 'POST', credentials: 'same-origin', cache: 'no-store', headers: {'Content-Type': 'application/json'}, body: JSON.stringify({host, ...body})});
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (!r.ok) throw Error(j.error || (r.status === 403 ? 'Not allowed from this session' : r.status === 413 ? 'The request is too large' : 'Request failed (' + r.status + ')'));
 return j;
}
function status(text, bad) { const m = $('tl-msg'); if (m) { m.textContent = text || ''; m.className = 'tl-msg' + (bad ? ' tl-bad' : ''); } }
async function act(label, t, body, after) {
 if (busy) return;
 busy = true; status(label + '…');
 try { const j = await post(t, body); status(label + ': done'); if (after) await after(j); }
 catch (e) { status(e.message, true); }
 finally { busy = false; }
}
async function load(t, body) {
 const mine = ++seq; busy = true;
 const box = $('tl-body');
 if (box) box.replaceChildren(h('p', {class: 'tl-wait', text: S.kind === 'windows' ? 'Asking the device… (Windows opens an agent PowerShell session; this takes a few seconds)' : 'Asking the device…'}));
 status('');
 try {
  const j = await post(t, {action: 'list', ...body});
  if (mine !== seq) return;
  view[t] = {...(view[t] || {}), data: j};
 } catch (e) { if (mine === seq) view[t] = {...(view[t] || {}), data: null, error: e.message}; }
 finally { if (mine === seq) busy = false; }
 if (mine === seq && tool === t) draw();
}
const can = () => S && S.can_change === true && !(typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true);
const btn = (text, onclick, cls, title) => h('button', {type: 'button', class: 'button secondary tl-btn' + (cls ? ' ' + cls : ''), text, onclick, title});
const changeBtn = (text, onclick, cls, title) => can() ? h('span', {'data-hx-change': true}, btn(text, onclick, cls, title)) : null;
function table(heads, rows, empty) {
 if (!rows.length) return h('p', {class: 'tl-empty', text: empty || 'Nothing to show.'});
 return h('div', {class: 'tl-table-wrap'}, h('table', {class: 'tl-table'}, h('thead', {}, h('tr', {}, heads.map(x => h('th', {scope: 'col', text: x})))), h('tbody', {}, rows)));
}
const td = (v, cls) => h('td', {class: cls}, v instanceof Node ? v : (v === null || v === undefined || v === '' ? '—' : String(v)));
function filterBox(key, placeholder) {
 const v = view[tool] || (view[tool] = {});
 return h('input', {type: 'search', class: 'tl-search', placeholder, 'aria-label': placeholder, value: v[key] || '', oninput: e => { v[key] = e.target.value; drawBody(); }});
}
const match = (q, ...xs) => !q || xs.some(x => String(x ?? '').toLowerCase().includes(q.toLowerCase()));

// ---------------------------------------------------------------------------------------------------------- files
function joinPath(dir, name) { const sep = S.kind === 'windows' ? '\\' : '/'; return dir.endsWith(sep) ? dir + name : dir + sep + name; }
function openPath(p) { (view.files || (view.files = {})).path = p; load('files', {path: p}); }
async function download(p, name) {
 await act('Downloading ' + name, 'files', {action: 'download', path: p}, j => {
  const bytes = Uint8Array.from(atob(j.data), c => c.charCodeAt(0));
  const a = h('a', {href: URL.createObjectURL(new Blob([bytes], {type: 'application/octet-stream'})), download: j.name || name});
  document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
 });
}
async function upload(dir, file) {
 if (busy || !file) return;
 if (file.size > (S.upload_limit || 0)) { status(`Files up to ${size(S.upload_limit)} can be uploaded to this device here; use a remote session for larger files.`, true); return; }
 const data = await file.arrayBuffer();
 const sum = Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256', data)), b => b.toString(16).padStart(2, '0')).join('');
 const exists = (view.files?.data?.entries || []).some(e => e.name === file.name);
 if (exists && !confirm(`Replace “${file.name}” on ${host}?`)) return;
 busy = true; status('Uploading ' + file.name + '…');
 try {
  const q = new URLSearchParams({host, path: dir, name: file.name, size: String(file.size), sha256: sum});
  if (exists) q.set('overwrite', '1');
  const r = await fetch(API + 'files/upload?' + q, {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/octet-stream'}, body: data});
  let j = {}; try { j = await r.json(); } catch (e) { /* not JSON */ }
  if (!r.ok) throw Error(j.error || 'Upload failed (' + r.status + ')');
  status('Uploaded ' + file.name); busy = false; load('files', {path: dir});
 } catch (e) { status(e.message, true); }
 finally { busy = false; }
}
function filesView() {
 const v = view.files || (view.files = {}), d = v.data, dir = d?.path ?? v.path ?? (S.kind === 'windows' ? '' : '/');
 const go = h('input', {type: 'text', class: 'tl-path', value: dir, 'aria-label': 'Folder', placeholder: S.kind === 'windows' ? 'C:\\ (empty: drives)' : '/'});
 go.addEventListener('keydown', e => { if (e.key === 'Enter') openPath(go.value.trim()); });
 const pick = h('input', {type: 'file', hidden: true, onchange: e => { upload(dir, e.target.files[0]); e.target.value = ''; }});
 const bar = h('div', {class: 'tl-bar'},
  btn('Up', () => openPath(d?.parent ?? ''), null, 'Parent folder'), go, btn('Open', () => openPath(go.value.trim())), btn('Refresh', () => openPath(dir)),
  dir ? changeBtn('New folder', () => { const n = prompt('Name of the new folder in ' + dir); if (n) act('Creating ' + n, 'files', {action: 'mkdir', path: dir, name: n}, () => openPath(dir)); }) : null,
  dir ? changeBtn('Upload', () => pick.click(), null, `Up to ${size(S.upload_limit)} on this device`) : null, pick, filterBox('q', 'Filter names'));
 return [bar, d?.space ? h('p', {class: 'tl-note', text: `${size(d.space.free)} free of ${size(d.space.total)}`}) : null];
}
function filesBody() {
 const v = view.files, d = v.data;
 if (!d) return h('p', {class: 'tl-empty tl-bad', text: v.error || 'Not loaded.'});
 const rows = d.entries.filter(e => match(v.q, e.name)).map(e => {
  const full = d.path ? joinPath(d.path, e.name) : e.name, isDir = ['dir', 'dirlink', 'drive'].includes(e.type);
  const name = isDir ? h('a', {href: '#', class: 'tl-dir', onclick: ev => { ev.preventDefault(); openPath(full); }, text: e.name + (e.type === 'drive' ? (e.label ? ` (${e.label})` : '') : '')}) : h('span', {text: e.name});
  const tools = h('span', {class: 'tl-actions'},
   e.type === 'file' ? changeBtn('Download', () => download(full, e.name)) : null,
   e.type !== 'drive' ? changeBtn('Rename', () => { const n = prompt('New name for ' + e.name, e.name); if (n && n !== e.name) act('Renaming', 'files', {action: 'rename', path: full, name: n}, () => openPath(d.path)); }) : null,
   e.type !== 'drive' ? changeBtn('Delete', () => {
    let recursive = false;
    if (e.type === 'dir') { if (!confirm(`Delete the folder “${full}” on ${host}?`)) return; recursive = confirm('Also delete everything inside it? Cancel deletes it only when it is empty.'); }
    else if (!confirm(`Delete “${full}” on ${host}? This cannot be undone.`)) return;
    act('Deleting ' + e.name, 'files', {action: 'delete', path: full, recursive}, () => openPath(d.path));
   }, 'tl-danger') : null);
  return h('tr', {}, td(name), td(e.type === 'drive' ? `${e.drive}${e.format ? ' · ' + e.format : ''}` : e.type === 'file' ? size(e.size) : e.type === 'dirlink' ? 'folder link' : e.type === 'link' ? 'link → ' + (e.target || '') : e.type === 'dir' ? 'folder' : e.type),
   td(e.type === 'drive' ? (Number.isFinite(e.free) ? `${size(e.free)} free of ${size(e.size)}` : 'not ready') : when(e.modified)),
   td(S.kind === 'windows' ? (e.attributes || '') : `${e.mode || ''} ${e.owner || ''}:${e.group || ''}`, 'tl-mono'), td(tools));
 });
 return [table(['Name', 'Type / size', 'Modified', S.kind === 'windows' ? 'Attributes' : 'Mode and owner', ''], rows, 'This folder is empty.'),
  d.truncated ? h('p', {class: 'tl-note', text: 'Only the first 5,000 entries are shown.'}) : null];
}

// ------------------------------------------------------------------------------------------------------- services
function servicesView() {
 const v = view.services || (view.services = {});
 const state = h('select', {'aria-label': 'State', onchange: e => { v.state = e.target.value; drawBody(); }}, ['', 'running', 'stopped'].map(x => h('option', {value: x, text: x ? x[0].toUpperCase() + x.slice(1) : 'Any state', selected: v.state === x})));
 return [h('div', {class: 'tl-bar'}, btn('Refresh', () => load('services')), filterBox('q', 'Filter services'), state)];
}
function servicesBody() {
 const v = view.services, d = v.data;
 if (!d) return h('p', {class: 'tl-empty tl-bad', text: v.error || 'Not loaded.'});
 const win = d.manager === 'windows', running = s => win ? s.active === 'Running' : s.active === 'active';
 const rows = d.services.filter(s => match(v.q, s.name, s.display, s.description) && (!v.state || (v.state === 'running') === running(s))).map(s => {
  const run = (action, extra) => act(`${action[0].toUpperCase() + action.slice(1)} ${s.name}`, 'services', {action, name: s.name, ...extra}, () => load('services'));
  const tools = h('span', {class: 'tl-actions'},
   !running(s) ? changeBtn('Start', () => run('start')) : null,
   running(s) ? changeBtn('Stop', () => { if (confirm(`Stop ${s.name} on ${host}?`)) run('stop'); }, 'tl-danger') : null,
   running(s) ? changeBtn('Restart', () => { if (confirm(`Restart ${s.name} on ${host}?`)) run('restart'); }) : null,
   !win && ['enabled', 'disabled'].includes(s.startup) ? changeBtn(s.startup === 'enabled' ? 'Disable' : 'Enable', () => run(s.startup === 'enabled' ? 'disable' : 'enable')) : null,
   win && can() ? h('select', {'data-hx-change': true, class: 'tl-mini', 'aria-label': 'Startup type of ' + s.name, onchange: e => { const m = e.target.value; e.target.value = ''; if (m) run('startup', {startup: m}); }},
    h('option', {value: '', text: 'Startup…'}), ['Automatic', 'AutomaticDelayed', 'Manual', 'Disabled'].map(m => h('option', {value: m, text: m === 'AutomaticDelayed' ? 'Automatic (delayed)' : m}))) : null);
  return h('tr', {}, td(h('span', {}, h('b', {text: win ? s.display || s.name : s.name}), h('br'), h('small', {class: 'tl-sub', text: win ? s.name + (s.description ? ' · ' + s.description : '') : s.description || ''}))),
   td(h('span', {class: 'tl-state', 'data-on': String(running(s)), text: win ? s.active : `${s.active} (${s.sub})`})), td(s.startup), td(win ? s.account : s.load), td(tools));
 });
 return table(['Service', 'State', 'Startup', win ? 'Account' : 'Unit', ''], rows, 'No matching services.');
}

// ------------------------------------------------------------------------------------------------------ processes
function processesView() {
 const v = view.processes || (view.processes = {sort: 'cpu'});
 const sort = h('select', {'aria-label': 'Sort', onchange: e => { v.sort = e.target.value; drawBody(); }}, [['cpu', 'Highest CPU'], ['memory_mb', 'Most memory'], ['name', 'Name'], ['pid', 'PID']].map(([k, l]) => h('option', {value: k, text: l, selected: v.sort === k})));
 return [h('div', {class: 'tl-bar'}, btn('Refresh', () => load('processes')), filterBox('q', 'Filter name, user, PID or command'), sort),
  h('p', {class: 'tl-note', text: 'CPU is the share of all processors over half a second when the list was taken.'})];
}
function processesBody() {
 const v = view.processes, d = v.data;
 if (!d) return h('p', {class: 'tl-empty tl-bad', text: v.error || 'Not loaded.'});
 const key = v.sort || 'cpu';
 const list = d.processes.filter(p => match(v.q, p.name, p.user, p.pid, p.command)).sort((a, b) => key === 'name' ? a.name.localeCompare(b.name) : key === 'pid' ? a.pid - b.pid : (b[key] ?? -1) - (a[key] ?? -1));
 const rows = list.slice(0, 1000).map(p => h('tr', {}, td(p.pid, 'tl-num'), td(h('span', {}, h('b', {text: p.name}), p.command ? h('br') : null, p.command ? h('small', {class: 'tl-sub tl-mono', text: p.command}) : null)),
  td(p.user), td(Number.isFinite(p.cpu) ? p.cpu.toFixed(1) + ' %' : '—', 'tl-num'), td(Number.isFinite(p.memory_mb) ? p.memory_mb.toFixed(1) + ' MB' : '—', 'tl-num'), td(when(p.started)),
  td(h('span', {class: 'tl-actions'}, changeBtn('End', () => { if (confirm(`End ${p.name} (PID ${p.pid}) on ${host}?`)) act('Ending ' + p.name, 'processes', {action: 'kill', pid: p.pid, name: p.name}, () => load('processes')); }, 'tl-danger'),
   changeBtn(S.kind === 'windows' ? 'End tree' : 'Kill', () => { if (confirm(S.kind === 'windows' ? `End ${p.name} (PID ${p.pid}) and every process it started?` : `Kill ${p.name} (PID ${p.pid}) at once (SIGKILL), without letting it clean up?`)) act('Ending ' + p.name, 'processes', {action: 'kill', pid: p.pid, name: p.name, ...(S.kind === 'windows' ? {tree: true} : {force: true})}, () => load('processes')); }, 'tl-danger')))));
 return [table(['PID', 'Process', 'User', 'CPU', 'Memory', 'Started', ''], rows, 'No matching processes.'), list.length > 1000 ? h('p', {class: 'tl-note', text: `Showing 1,000 of ${list.length}; filter to narrow it down.`}) : null];
}

// ----------------------------------------------------------------------------------------------------- event logs
const LEVELS = {windows: [[0, 'Any level'], [1, 'Critical'], [2, 'Error and worse'], [3, 'Warning and worse'], [4, 'Information and worse']],
 linux: [[-1, 'Any priority'], [2, 'Critical and worse'], [3, 'Error and worse'], [4, 'Warning and worse'], [6, 'Info and worse']]};
function eventsQuery() {
 const v = view.events, q = {log: v.log ?? (S.kind === 'windows' ? 'System' : ''), hours: v.hours || 24, count: v.count || 200};
 if (v.level > 0 || (S.kind === 'linux' && v.level >= 0)) q.level = v.level;
 if (v.text) q.text = v.text;
 return q;
}
function eventsView() {
 const v = view.events || (view.events = {level: S.kind === 'windows' ? 3 : 4, hours: 24}), d = v.data;
 const logs = d?.logs || (S.kind === 'windows' ? ['Application', 'System', 'Security', 'Setup'].map(n => ({name: n, label: n})) : [{name: '', label: 'All (system journal)'}, {name: 'kernel', label: 'Kernel'}]);
 const cur = v.log ?? (S.kind === 'windows' ? 'System' : '');
 const log = h('input', {type: 'text', class: 'tl-log', list: 'tl-logs', value: cur, 'aria-label': S.kind === 'windows' ? 'Log' : 'Unit (empty: all)', placeholder: S.kind === 'windows' ? 'Log name' : 'Unit, e.g. ssh.service (empty: all)', onchange: e => { v.log = e.target.value.trim(); }});
 const lvl = h('select', {'aria-label': 'Level', onchange: e => { v.level = +e.target.value; }}, LEVELS[S.kind].map(([k, l]) => h('option', {value: k, text: l, selected: v.level === k})));
 const hours = h('select', {'aria-label': 'Time range', onchange: e => { v.hours = +e.target.value; }}, [[1, 'Last hour'], [24, 'Last 24 hours'], [168, 'Last 7 days'], [720, 'Last 30 days']].map(([k, l]) => h('option', {value: k, text: l, selected: v.hours === k})));
 const text = h('input', {type: 'search', class: 'tl-search', placeholder: 'Contains text', 'aria-label': 'Contains text', value: v.text || '', onchange: e => { v.text = e.target.value; }});
 return [h('div', {class: 'tl-bar'}, log, h('datalist', {id: 'tl-logs'}, logs.map(x => h('option', {value: x.name, label: x.label}))), lvl, hours, text, btn('Show', () => load('events', eventsQuery())))];
}
function eventsBody() {
 const v = view.events, d = v.data;
 if (!d) return h('p', {class: 'tl-empty' + (v.error ? ' tl-bad' : ''), text: v.error || 'Choose a log and press Show.'});
 const rows = d.events.map(e => h('tr', {}, td(when(e.time)), td(h('span', {class: 'tl-level', 'data-level': e.level, text: e.level})), td(e.source), S.kind === 'windows' ? td(e.id, 'tl-num') : null,
  td(h('details', {class: 'tl-msgcell'}, h('summary', {text: (e.message || '').split('\n')[0].slice(0, 200) || '(no message)'}), h('pre', {text: e.message || ''})))));
 return [table(['Time', 'Level', 'Source', S.kind === 'windows' ? 'ID' : null, 'Message'].filter(Boolean), rows, 'No events match.'), d.events.length >= (v.count || 200) ? h('p', {class: 'tl-note', text: 'Newest ' + (v.count || 200) + ' shown; narrow the filter to see older ones.'}) : null];
}

// ------------------------------------------------------------------------------------------------------- registry
const KINDS = ['String', 'ExpandString', 'MultiString', 'DWord', 'QWord', 'Binary'];
function openKey(p) { (view.registry || (view.registry = {})).path = p; view.registry.edit = null; load('registry', {path: p}); }
function registryView() {
 const v = view.registry || (view.registry = {}), d = v.data, key = d?.path ?? v.path ?? '';
 const go = h('input', {type: 'text', class: 'tl-path', value: key, 'aria-label': 'Key', placeholder: 'HKLM\\SOFTWARE (empty: hives)'});
 go.addEventListener('keydown', e => { if (e.key === 'Enter') openKey(go.value.trim()); });
 const up = key.includes('\\') ? key.slice(0, key.lastIndexOf('\\')) : '';
 return [h('div', {class: 'tl-bar'}, btn('Up', () => openKey(up)), go, btn('Open', () => openKey(go.value.trim())), btn('Refresh', () => openKey(key)),
  key ? changeBtn('New key', () => { const n = prompt('Name of the new key under ' + key); if (n) act('Creating key', 'registry', {action: 'create_key', path: key, name: n}, () => openKey(key)); }) : null,
  key ? changeBtn('New value', () => { v.edit = {name: '', kind: 'String', data: '', isNew: true}; drawBody(); }) : null,
  key.split('\\').length > 2 ? changeBtn('Delete key', () => { if (confirm(`Delete the key ${key} and everything under it on ${host}? This cannot be undone.`)) act('Deleting key', 'registry', {action: 'delete_key', path: key}, () => openKey(up)); }, 'tl-danger') : null),
  h('p', {class: 'tl-note', text: 'The device reads the registry as SYSTEM: HKCU is SYSTEM\'s own; a signed-in user\'s settings are under HKU\\<SID>.'})];
}
function valueEditor(key, e) {
 const name = h('input', {type: 'text', value: e.name, disabled: !e.isNew, 'aria-label': 'Value name', placeholder: '(Default) when empty'});
 const kind = h('select', {'aria-label': 'Type'}, KINDS.map(k => h('option', {value: k, text: k, selected: e.kind === k})));
 const data = h('textarea', {rows: 3, 'aria-label': 'Data', placeholder: 'MultiString: one string per line · Binary: hex bytes such as 01 ff 0a'});
 data.value = Array.isArray(e.data) ? e.data.join('\n') : String(e.data ?? '');
 const save = () => {
  const k = kind.value, raw = data.value, body = {action: 'set', path: key, name: name.value, kind: k, data: k === 'MultiString' ? raw.split('\n') : raw};
  if (!confirm(`Set ${key}\\${name.value || '(Default)'} on ${host}?`)) return;
  act('Saving value', 'registry', body, () => openKey(key));
 };
 return h('div', {class: 'tl-form', 'data-hx-change': true}, h('label', {}, 'Name', name), h('label', {}, 'Type', kind), h('label', {class: 'tl-wide'}, 'Data', data),
  h('div', {class: 'tl-actions'}, btn('Save', save), btn('Cancel', () => { view.registry.edit = null; drawBody(); })));
}
function registryBody() {
 const v = view.registry, d = v.data;
 if (!d) return h('p', {class: 'tl-empty tl-bad', text: v.error || 'Not loaded.'});
 const keys = d.keys.map(k => h('li', {}, h('a', {href: '#', onclick: ev => { ev.preventDefault(); openKey(d.path ? d.path + '\\' + k : k); }, text: k})));
 const rows = d.values.map(x => h('tr', {}, td(x.name || '(Default)'), td(x.kind), td(Array.isArray(x.data) ? x.data.join(' · ') : x.data, 'tl-mono'),
  td(h('span', {class: 'tl-actions'}, changeBtn('Edit', () => { v.edit = {...x}; drawBody(); }),
   changeBtn('Delete', () => { if (confirm(`Delete the value ${x.name || '(Default)'} from ${d.path} on ${host}?`)) act('Deleting value', 'registry', {action: 'delete_value', path: d.path, name: x.name}, () => openKey(d.path)); }, 'tl-danger')))));
 return h('div', {class: 'tl-reg'}, h('div', {class: 'tl-keys'}, h('h3', {text: `Keys (${d.keys.length})`}), keys.length ? h('ul', {}, keys) : h('p', {class: 'tl-empty', text: 'No subkeys.'})),
  h('div', {class: 'tl-values'}, h('h3', {text: `Values (${d.values.length})`}), v.edit && can() ? valueEditor(d.path, v.edit) : null, d.path ? table(['Name', 'Type', 'Data', ''], rows, 'No values.') : null));
}

// ------------------------------------------------------------------------------------------------ scheduled tasks
function tasksView() {
 const v = view.tasks || (view.tasks = {});
 return [h('div', {class: 'tl-bar'}, btn('Refresh', () => load('tasks')), filterBox('q', 'Filter tasks'),
  S.kind === 'windows' ? h('label', {class: 'tl-check'}, h('input', {type: 'checkbox', checked: v.ms === true, onchange: e => { v.ms = e.target.checked; drawBody(); }}), 'Show Windows tasks (\\Microsoft\\)') : null,
  S.kind === 'windows' ? changeBtn('New task', () => { v.create = true; drawBody(); }) : null)];
}
function taskForm() {
 const f = {name: h('input', {type: 'text', maxlength: 200, placeholder: 'e.g. Clear temp folder'}), command: h('input', {type: 'text', placeholder: 'C:\\Windows\\System32\\cmd.exe'}),
  arguments: h('input', {type: 'text', placeholder: '/c del /q C:\\Temp\\*'}), trigger: h('select', {}, [['once', 'Once'], ['daily', 'Daily'], ['weekly', 'Weekly'], ['startup', 'At startup'], ['logon', 'At any user logon']].map(([k, l]) => h('option', {value: k, text: l}))),
  at: h('input', {type: 'datetime-local'}), description: h('input', {type: 'text', maxlength: 500})};
 const days = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday'].map(d => h('label', {class: 'tl-check'}, h('input', {type: 'checkbox', value: d}), d.slice(0, 3)));
 const save = () => {
  const body = {action: 'create', name: f.name.value.trim(), command: f.command.value.trim(), arguments: f.arguments.value, trigger: f.trigger.value, description: f.description.value};
  if (!['startup', 'logon'].includes(body.trigger)) body.at = f.at.value;
  if (body.trigger === 'weekly') body.days = days.map(l => l.firstChild).filter(x => x.checked).map(x => x.value);
  if (!confirm(`Create the task \\HyperX\\${body.name} on ${host}? It runs ${body.command} as SYSTEM.`)) return;
  act('Creating task', 'tasks', body, () => { view.tasks.create = false; return load('tasks'); });
 };
 return h('div', {class: 'tl-form', 'data-hx-change': true}, h('h3', {class: 'tl-wide', text: 'New task (runs as SYSTEM, in the \\HyperX\\ folder)'}),
  h('label', {}, 'Name', f.name), h('label', {}, 'Program', f.command), h('label', {}, 'Arguments', f.arguments), h('label', {}, 'When', f.trigger), h('label', {}, 'Start (device time)', f.at),
  h('div', {class: 'tl-wide tl-days'}, 'Weekly on: ', days), h('label', {class: 'tl-wide'}, 'Description', f.description),
  h('div', {class: 'tl-actions'}, btn('Create', save), btn('Cancel', () => { view.tasks.create = false; drawBody(); })));
}
const RESULT = r => r === 0 ? 'Success' : r === 267009 ? 'Running' : r === 267011 ? 'Never run' : Number.isFinite(r) ? '0x' + (r >>> 0).toString(16).toUpperCase() : '—';
function tasksBody() {
 const v = view.tasks, d = v.data;
 if (!d) return h('p', {class: 'tl-empty tl-bad', text: v.error || 'Not loaded.'});
 const run = (action, t, label) => act(label, 'tasks', {action, ...(S.kind === 'windows' ? {path: t.path, name: t.name} : {name: t.name})}, () => load('tasks'));
 if (S.kind === 'windows') {
  const rows = d.tasks.filter(t => (v.ms || !t.path.startsWith('\\Microsoft\\')) && match(v.q, t.path, t.name, t.description, ...(t.actions || []))).map(t => h('tr', {},
   td(h('span', {}, h('b', {text: t.name}), h('br'), h('small', {class: 'tl-sub', text: t.path + (t.description ? ' · ' + t.description : '')}))), td(t.state, 'tl-nw'), td((t.actions || []).join('\n'), 'tl-mono tl-pre'),
   td((t.triggers || []).map(x => x.replace(/(\d{4}-\d\d-\d\d)T(\d\d:\d\d)(:\d\d)?\S*/, '$1 $2')).join('\n'), 'tl-pre'), td(t.run_as, 'tl-nw'), td(when(t.last)), td(RESULT(t.result)), td(when(t.next)),
   td(h('span', {class: 'tl-actions'}, changeBtn('Run', () => run('run', t, 'Starting ' + t.name)), t.state === 'Running' ? changeBtn('Stop', () => run('stop', t, 'Stopping ' + t.name)) : null,
    changeBtn(t.state === 'Disabled' ? 'Enable' : 'Disable', () => run(t.state === 'Disabled' ? 'enable' : 'disable', t, t.state === 'Disabled' ? 'Enabling' : 'Disabling')),
    !t.path.startsWith('\\Microsoft\\') ? changeBtn('Delete', () => { if (confirm(`Delete the task ${t.path}${t.name} on ${host}?`)) run('delete', t, 'Deleting ' + t.name); }, 'tl-danger') : null))));
  return [v.create && can() ? taskForm() : null, table(['Task', 'State', 'Runs', 'Triggers', 'Runs as', 'Last run', 'Last result', 'Next run', ''], rows, 'No matching tasks.')];
 }
 const timers = d.timers.filter(t => match(v.q, t.name, t.activates, t.description)).map(t => h('tr', {},
  td(h('span', {}, h('b', {text: t.name}), h('br'), h('small', {class: 'tl-sub', text: (t.activates ? 'runs ' + t.activates : '') + (t.description ? ' · ' + t.description : '')}))),
  td(`${t.active || '—'} · ${t.startup || '—'}`), td(when(t.last)), td(t.result ? t.result + (t.exit_code && t.exit_code !== '0' ? ' (exit ' + t.exit_code + ')' : '') : '—'), td(when(t.next)),
  td(h('span', {class: 'tl-actions'}, t.activates ? changeBtn('Run now', () => run('run', t, 'Starting ' + t.activates)) : null,
   t.startup === 'enabled' ? changeBtn('Disable', () => run('disable', t, 'Disabling ' + t.name)) : t.startup === 'disabled' ? changeBtn('Enable', () => run('enable', t, 'Enabling ' + t.name)) : null))));
 const cron = d.cron.filter(c => match(v.q, c.file, c.user, c.command)).map(c => h('tr', {}, td(c.schedule, 'tl-mono'), td(c.user), td(c.command, 'tl-mono'), td(c.file, 'tl-mono')));
 return [h('h3', {class: 'tl-h3', text: 'systemd timers'}), table(['Timer', 'State', 'Last run', 'Last result', 'Next run', ''], timers, 'No matching timers.'),
  h('h3', {class: 'tl-h3', text: 'cron (read-only)'}), table(['Schedule', 'User', 'Command', 'File'], cron, 'No matching cron entries.')];
}

// ------------------------------------------------------------------------------------------------------- the tab
const VIEWS = {files: [filesView, filesBody], services: [servicesView, servicesBody], processes: [processesView, processesBody],
 events: [eventsView, eventsBody], registry: [registryView, registryBody], tasks: [tasksView, tasksBody]};
function drawBody() { const b = $('tl-body'); if (b && tool && VIEWS[tool]) b.replaceChildren(...[VIEWS[tool][1]()].flat().filter(Boolean)); }
function choose(t) {
 tool = t; draw();
 const v = view[t];
 if (!v || (!v.data && !v.error)) {
  if (t === 'files') openPath(S.kind === 'windows' ? '' : '/');
  else if (t === 'registry') openKey('');
  else if (t === 'events') { view.events = view.events || {level: S.kind === 'windows' ? 3 : 4, hours: 24}; draw(); load('events', eventsQuery()); }
  else load(t);
 }
}
function draw() {
 const root = $('hd-tools');
 if (!root) return;
 if (!S) { root.replaceChildren(h('article', {class: 'panel hd-panel'}, h('p', {class: 'tl-wait', text: 'Checking what this device offers…'}))); return; }
 const head = h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Remote tools'}),
  h('p', {text: `Work on ${host} without opening a session. ${S.kind === 'windows' ? 'Runs as SYSTEM through the agent PowerShell channel.' : 'Runs as root over the managed SSH trust, or through the agent where root SSH logins are off.'} Every request is written to the audit log.`})),
  h('span', {id: 'tl-msg', class: 'tl-msg', role: 'status'}));
 if (S.error || !S.available || !S.can_view) {
  const why = S.error || (!S.can_view ? 'Your role does not include Remote tools for this device. Ask a HyperX RMM administrator.' : S.reason || 'Not available for this device right now.');
  root.replaceChildren(h('article', {class: 'panel hd-panel'}, head, h('p', {class: 'tl-empty', text: why})));
  return;
 }
 const tabs = h('div', {class: 'tl-tabs', role: 'group', 'aria-label': 'Tools'}, S.tools.map(t => h('button', {type: 'button', 'aria-pressed': String(t.key === tool), text: t.label, onclick: () => choose(t.key)})));
 const notes = [!can() ? h('p', {class: 'tl-note', text: 'Your role can look but not change anything here.'}) : null,
  can() && S.change_needs_approval ? h('p', {class: 'tl-note', text: 'Changes need a second person\'s approval: the first try files a request; repeat the change once it is approved under Users & roles › Approvals.'}) : null];
 root.replaceChildren(h('article', {class: 'panel hd-panel tl-root'}, head, tabs, ...notes, h('div', {class: 'tl-view'}, tool ? VIEWS[tool][0]() : null), h('div', {id: 'tl-body', class: 'tl-body'})));
 drawBody();
}
async function start() {
 const name = deviceName(), p = panel();
 if (!name || !p || p.hidden) return;
 if (name === host && S && !S.error) return;
 host = name; S = null; tool = null; for (const k of Object.keys(view)) delete view[k]; seq++;
 draw();
 try {
  const r = await fetch(API + 'state?host=' + encodeURIComponent(name), {cache: 'no-store', credentials: 'same-origin'});
  const j = await r.json().catch(() => ({}));
  if (deviceName() !== name) return;
  S = r.ok ? j : {error: j.error || (r.status === 403 ? 'Remote tools are not available from this workstation or for your role.' : 'Remote tools are unavailable (' + r.status + ').')};
 } catch (e) { S = {error: 'Remote tools are unavailable right now.'}; }
 draw();
 if (S.available && S.can_view && S.tools.length) choose(S.tools[0].key);
}
function init() {
 const p = panel();
 if (!p) return;
 new MutationObserver(start).observe(p, {attributes: true, attributeFilter: ['hidden']});
 window.addEventListener('hashchange', () => { if (deviceName() !== host) { host = null; S = null; } start(); });
 start();
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
