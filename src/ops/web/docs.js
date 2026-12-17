/* HX DEVICE DOCS 1.0.0: the device page's Documentation tab. Notes, runbooks (numbered steps), links and attachments
 * per device. Data: GET /api/docs?host=, changes: POST /api/docs (JSON) and /api/docs/upload (one file), downloads:
 * GET /api/docs/file. Everything is shown as text, never as HTML; attachments are always downloaded. Read-only users
 * read everything and get no change controls (data-hx-change; the server refuses their changes anyway). */
(() => {
'use strict';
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
const KIND = {note: 'Note', runbook: 'Runbook', link: 'Link'};
const when = t => t ? new Date(t * 1000).toLocaleString(undefined, {year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit'}) : '—';
const size = n => n < 1024 ? n + ' bytes' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : (n / 1048576).toFixed(1) + ' MB';
let D = null, host = null, failed = false, editing = null, busy = false;
const ro = () => !D || D.read_only === true || (typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true);
function deviceName() { const m = /^#device\/([A-Za-z0-9][A-Za-z0-9-]{0,63})\//.exec(location.hash); return m ? m[1] : null; }

async function load(force) {
 const name = deviceName();
 if (!name || !$('hd-docs')) return;
 if (name !== host) { D = null; editing = null; host = name; render(); }
 try {
  const r = await fetch('/api/docs?host=' + encodeURIComponent(name), {cache: 'no-store', credentials: 'same-origin'});
  if (!r.ok) throw Error();
  const d = await r.json();
  if (deviceName() !== name) return;
  D = d; failed = false;
 } catch (e) { failed = true; }
 if (force || !editing) render();
}
async function send(path, body, type) {
 const r = await fetch(path, {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': type || 'application/json', 'X-HX-Docs': '1'}, body: type ? body : JSON.stringify(body)});
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (!r.ok) throw Error(j.error || (r.status === 403 ? 'Not allowed from this session' : 'Request failed (' + r.status + ')'));
 return j;
}
async function act(msg, body, done) {
 if (busy) return;
 busy = true; msg.textContent = 'Saving…'; msg.className = 'dx-msg';
 try { await send('/api/docs', {host, ...body}); editing = null; await load(true); done && done(); }
 catch (e) { msg.textContent = e.message; msg.className = 'dx-msg dx-bad'; }
 finally { busy = false; }
}

// ------------------------------------------------------------ entries
function entryCard(e, admin, msg) {
 const head = h('div', {class: 'dx-head'},
  h('span', {class: 'dx-kind dx-' + e.kind, text: KIND[e.kind]}),
  h('h3', {text: e.title}), e.pinned ? h('span', {class: 'dx-pin', title: 'Pinned', text: 'Pinned'}) : null,
  admin ? h('span', {class: 'dx-tools', 'data-hx-change': true},
   h('button', {type: 'button', class: 'button secondary', text: e.pinned ? 'Unpin' : 'Pin', onclick: () => act(msg, {action: 'entry_pin', id: e.id, pinned: !e.pinned})}),
   h('button', {type: 'button', class: 'button secondary', text: 'Edit', onclick: () => { editing = e.id; render(); }}),
   h('button', {type: 'button', class: 'button secondary dx-danger', text: 'Delete', onclick: () => { if (confirm(`Delete “${e.title}”?`)) act(msg, {action: 'entry_delete', id: e.id}); }})) : null);
 let body;
 if (e.kind === 'runbook') body = h('ol', {class: 'dx-steps'}, ...e.steps.map((s, i) => h('li', {}, h('label', {}, h('input', {type: 'checkbox', 'aria-label': 'Step ' + (i + 1) + ' done'}), h('span', {class: 'dx-text', text: s})))));
 else if (e.kind === 'link') body = h('p', {}, h('a', {href: e.url, target: '_blank', rel: 'noopener noreferrer', class: 'dx-url', text: e.url}), e.body ? h('span', {class: 'dx-desc', text: ' · ' + e.body}) : null);
 else body = h('div', {class: 'dx-text', text: e.body});
 return h('article', {class: 'dx-card' + (e.pinned ? ' dx-pinned' : '')}, head, body,
  h('small', {class: 'dx-meta', text: `Changed ${when(e.updated)} by ${e.updated_by}` + (e.created_by !== e.updated_by || e.created !== e.updated ? ` · added ${when(e.created)} by ${e.created_by}` : '')}));
}
function editor(kind, e, msg) {
 e = e || {};
 const title = h('input', {type: 'text', maxlength: 120, value: e.title || '', required: true, placeholder: kind === 'runbook' ? 'e.g. Restart the backup service' : kind === 'link' ? 'e.g. iDRAC console' : 'e.g. Site contact and warranty'});
 const pinned = h('input', {type: 'checkbox'}); pinned.checked = !!e.pinned;
 let main, extra = null;
 if (kind === 'runbook') main = h('textarea', {rows: 8, maxlength: 60000, placeholder: 'One step per line'}, (e.steps || []).join('\n'));
 else if (kind === 'link') { main = h('input', {type: 'url', maxlength: 2000, value: e.url || '', required: true, placeholder: 'https://'}); extra = h('input', {type: 'text', maxlength: 300, value: e.body || '', placeholder: 'What it is (optional)'}); }
 else main = h('textarea', {rows: 8, maxlength: 20000, placeholder: 'Plain text. Keep passwords in Workspace › IT documentation › Passwords, not here.'}, e.body || '');
 const form = h('form', {class: 'dx-form', 'data-hx-change': true},
  h('h3', {text: (e.id ? 'Edit ' : 'New ') + KIND[kind].toLowerCase()}),
  h('label', {}, 'Title', title),
  h('label', {}, kind === 'runbook' ? 'Steps' : kind === 'link' ? 'Address' : 'Note', main),
  extra ? h('label', {}, 'Description', extra) : null,
  h('label', {class: 'dx-check'}, pinned, 'Pin to the top'),
  h('div', {class: 'dx-actions'}, h('button', {type: 'submit', class: 'button', text: 'Save'}), h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: () => { editing = null; render(); }})));
 form.addEventListener('submit', ev => {
  ev.preventDefault();
  const body = {action: 'entry_save', title: title.value, pinned: pinned.checked};
  if (e.id) body.id = e.id; else body.kind = kind;
  if (kind === 'runbook') body.steps = main.value.split('\n').map(s => s.trim()).filter(Boolean);
  else if (kind === 'link') { body.url = main.value.trim(); body.body = extra.value; }
  else body.body = main.value;
  act(msg, body);
 });
 setTimeout(() => title.focus());
 return form;
}

// ------------------------------------------------------------ attachments
function attachments(admin, msg) {
 const rows = D.attachments.map(a => h('tr', {},
  h('td', {}, h('a', {href: `/api/docs/file?host=${encodeURIComponent(host)}&id=${a.id}`, download: a.name, text: a.name}), a.note ? h('small', {text: a.note}) : null),
  h('td', {text: size(a.size)}), h('td', {text: `${when(a.created)} · ${a.created_by}`}),
  h('td', {class: 'dx-sha', title: 'SHA-256 ' + a.sha256, text: a.sha256.slice(0, 12)}),
  admin ? h('td', {'data-hx-change': true}, h('button', {type: 'button', class: 'button secondary dx-danger', text: 'Delete', onclick: () => { if (confirm(`Delete ${a.name}?`)) act(msg, {action: 'attachment_delete', id: a.id}); }})) : null));
 const table = D.attachments.length ? h('div', {class: 'hd-table-wrap'}, h('table', {class: 'dx-files'}, h('thead', {}, h('tr', {}, h('th', {text: 'File'}), h('th', {text: 'Size'}), h('th', {text: 'Added'}), h('th', {text: 'SHA-256'}), admin ? h('th', {'data-hx-change': true}) : null)), h('tbody', {}, rows))) : h('p', {class: 'dx-none', text: 'No attachments.'});
 let form = null;
 if (admin) {
  const file = h('input', {type: 'file', 'aria-label': 'File to attach'}), note = h('input', {type: 'text', maxlength: 200, placeholder: 'Description (optional)', 'aria-label': 'Attachment description'});
  form = h('form', {class: 'dx-upload', 'data-hx-change': true}, file, note, h('button', {type: 'submit', class: 'button secondary', text: 'Attach'}),
   h('small', {text: `Up to ${Math.round(D.limits.file / 1048576)} MB per file, ${D.limits.files} files per device.`}));
  form.addEventListener('submit', async ev => {
   ev.preventDefault();
   const f = file.files[0];
   if (!f || busy) return;
   if (f.size > D.limits.file) { msg.textContent = `${f.name} is larger than ${Math.round(D.limits.file / 1048576)} MB`; msg.className = 'dx-msg dx-bad'; return; }
   busy = true; msg.textContent = 'Uploading ' + f.name + '…'; msg.className = 'dx-msg';
   try { await send(`/api/docs/upload?host=${encodeURIComponent(host)}&name=${encodeURIComponent(f.name)}&note=${encodeURIComponent(note.value)}`, f, 'application/octet-stream'); await load(true); }
   catch (e) { msg.textContent = e.message; msg.className = 'dx-msg dx-bad'; }
   finally { busy = false; }
  });
 }
 return h('article', {class: 'panel hd-panel'}, h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Attachments'}), h('p', {text: 'Configuration exports, diagrams, warranty papers. Files are always downloaded, never opened in the console.'}))), table, form);
}

// ------------------------------------------------------------ the tab
function render() {
 const root = $('hd-docs');
 if (!root) return;
 if (!D) { root.replaceChildren(h('article', {class: 'panel hd-panel'}, h('h2', {text: 'Documentation'}), h('p', {text: failed ? 'Device documentation is unavailable right now.' : 'Loading…'}))); return; }
 const admin = !ro(), msg = h('span', {class: 'dx-msg', role: 'status'});
 const adders = admin ? h('div', {class: 'dx-add', 'data-hx-change': true}, ...Object.entries(KIND).map(([k, l]) => h('button', {type: 'button', class: 'button secondary', text: 'Add ' + l.toLowerCase(), onclick: () => { editing = 'new:' + k; render(); }}))) : null;
 const list = [];
 if (admin && typeof editing === 'string' && editing.startsWith('new:')) list.push(editor(editing.slice(4), null, msg));
 for (const e of D.entries) list.push(admin && editing === e.id ? editor(e.kind, e, msg) : entryCard(e, admin, msg));
 if (!D.entries.length && !list.length) list.push(h('p', {class: 'dx-none', text: admin ? 'Nothing written down for this device yet. Add a note (site, contacts, quirks), a runbook (steps for a recurring task) or a link (console, vendor page).' : 'Nothing written down for this device yet.'}));
 root.replaceChildren(...[
  h('article', {class: 'panel hd-panel'}, h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Notes, runbooks & links'}), h('p', {text: 'What anyone working on this device should know. Changes are written to the audit log.'})), msg), adders, h('div', {class: 'dx-list'}, list)),
  attachments(admin, msg),
  // HX IT DOCS 1.0: this device's passwords and checklists live on the IT documentation page
  window.hxITDocs ? h('p', {class: 'dx-none'}, 'Passwords, checklists and client documents: ', h('a', {href: '#itdocs', text: 'IT documentation for ' + host, onclick: e => { e.preventDefault(); window.hxITDocs.device(host); }})) : null].filter(Boolean));
}
function onRoute() { if (deviceName()) load(true); else { host = null; D = null; editing = null; } }
function init() {
 window.addEventListener('hashchange', onRoute);
 window.addEventListener('hx-role', () => render());
 document.addEventListener('visibilitychange', () => { if (!document.hidden && deviceName()) load(); });
 setInterval(() => { const p = document.querySelector('#device [data-hd-panel="docs"]'); if (!document.hidden && p && !p.hidden && deviceName()) load(); }, 60000);
 onRoute();
}
window.hxDocs = {reload: () => load(true)};
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
