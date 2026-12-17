/* HX IT DOCS 1.0: IT documentation (#itdocs). The knowledge base and client documents, checklists with saved ticks, and
 * a password vault per client. Data: GET /api/itdocs (hxitdocs.snapshot, never a password), GET /api/itdocs/search?q=,
 * changes and reveals: POST /api/itdocs. Text is always built as DOM nodes (never HTML); a revealed password is kept
 * in memory for 30 seconds and is not stored anywhere else by this page. */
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
  else if (k === 'checked') e.checked = !!v;
  else e.setAttribute(k, v === true ? '' : v);
 }
 for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
 return e;
}
const SHOW_SECONDS = 30;
let S = null, failed = false, view = 'docs', article = null, run = null, editing = null, dirty = false, found = null, searching = '';
const F = {client: '', q: '', device: ''};
const revealed = new Map();   // password id -> {value, until}
const readOnly = () => typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true;
const canDocs = () => !!(S && S.can_docs) && !readOnly();
const canPw = () => !!(S && S.can_edit_passwords) && !readOnly();
const when = t => t ? new Date(t * 1000).toLocaleString(undefined, {year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit'}) : '—';
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const who = s => String(s || '').split(' @ ')[0];
const clientName = id => id === null || id === undefined ? 'Shared' : ((S && S.clients.find(c => c.id === id)) || {name: 'Client #' + id}).name;
const devicesOf = cid => Object.entries((S && S.devices) || {}).filter(([, c]) => c === cid).map(([n]) => n).sort();
const matchClient = cid => F.client === '' || (F.client === 'shared' ? cid === null : cid === Number(F.client));
const matchText = (...xs) => { const q = F.q.trim().toLowerCase(); return !q || xs.some(x => String(x || '').toLowerCase().includes(q)); };

async function load(quiet) {
 try {
  const q = new URLSearchParams();
  if (article) q.set('article', String(article));
  if (run) q.set('run', String(run));
  const r = await fetch('/api/itdocs?' + q, {cache: 'no-store', credentials: 'same-origin'});
  if (!r.ok) throw Error();
  S = await r.json(); failed = false;
 } catch (e) { failed = true; }
 // The minute refresh never redraws over something being typed.
 if (location.hash === '#itdocs' && !(quiet && (dirty || editing || ($('it-root') && $('it-root').contains(document.activeElement) && document.activeElement.matches('input,textarea,select'))))) render();
}
async function post(body) {
 const r = await fetch('/api/itdocs', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json', 'X-HX-ITDocs': '1'}, body: JSON.stringify(body)});
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (!r.ok) throw Error(j.error || 'The change was not saved (' + r.status + ')');
 return j;
}
async function act(msg, body, done) {
 msg.textContent = 'Saving…'; msg.className = 'it-msg';
 try { const r = await post(body); dirty = false; if (done) done(r); await load(); }
 catch (e) { msg.textContent = e.message; msg.className = 'it-msg it-bad'; }
}
function confirmed(text) { return window.confirm(text); }

// ------------------------------------------------------------ safe formatting: # headings, - lists, 1. steps, ``` code
function inline(s) {
 const out = [], re = /(`[^`]+`)|(\*\*[^*]+\*\*)|(https?:\/\/[^\s<>"'`]+[^\s<>"'`.,;:!?)])/g;
 let i = 0, m;
 while ((m = re.exec(s))) {
  if (m.index > i) out.push(s.slice(i, m.index));
  if (m[1]) out.push(h('code', {text: m[1].slice(1, -1)}));
  else if (m[2]) out.push(h('b', {text: m[2].slice(2, -2)}));
  else out.push(h('a', {href: m[3], target: '_blank', rel: 'noopener noreferrer', text: m[3]}));
  i = re.lastIndex;
 }
 if (i < s.length) out.push(s.slice(i));
 return out;
}
function rich(text) {
 const out = [];
 let list = null, code = null;
 for (const raw of String(text || '').split('\n')) {
  if (code) { if (raw.trim().startsWith('```')) { out.push(h('pre', {class: 'it-code', text: code.join('\n')})); code = null; } else code.push(raw); continue; }
  if (raw.trim().startsWith('```')) { list = null; code = []; continue; }
  let m;
  if ((m = /^(#{1,3})\s+(.*)$/.exec(raw))) { list = null; out.push(h('h' + (m[1].length + 2), {}, inline(m[2]))); continue; }
  const ul = /^\s*[-*]\s+(.*)$/.exec(raw), ol = /^\s*\d+[.)]\s+(.*)$/.exec(raw);
  if (ul || ol) {
   const tag = ul ? 'UL' : 'OL';
   if (!list || list.tagName !== tag) { list = h(tag.toLowerCase()); out.push(list); }
   list.append(h('li', {}, inline((ul || ol)[1])));
   continue;
  }
  list = null;
  if (raw.trim()) out.push(h('p', {}, inline(raw)));
 }
 if (code) out.push(h('pre', {class: 'it-code', text: code.join('\n')}));
 return out;
}

// ------------------------------------------------------------ shared controls
function clientSelect(value, allowShared, label, onchange) {
 const s = h('select', {'aria-label': label || 'Client', onchange},
  allowShared ? h('option', {value: '', text: 'Shared (every client)'}) : null,
  ...S.clients.map(c => h('option', {value: String(c.id), text: c.name})));
 s.value = value === null || value === undefined ? (allowShared ? '' : String((S.clients[0] || {}).id || '')) : String(value);
 return s;
}
function deviceSelect(cid, value) {
 const s = h('select', {'aria-label': 'Device'}, h('option', {value: '', text: 'No device'}), ...devicesOf(cid).map(n => h('option', {value: n, text: n})));
 s.value = value || '';
 return s;
}
const field = (label, input, wide) => h('label', {class: wide ? 'it-wide' : null}, label, input);
function panel(title, sub, msg, ...kids) {
 return h('article', {class: 'panel it-panel'}, h('div', {class: 'it-head'}, h('div', {}, h('h2', {text: title}), sub ? h('p', {text: sub}) : null), msg || null), ...kids);
}

// ------------------------------------------------------------ articles
function articleForm(a, msg) {
 const title = h('input', {type: 'text', maxlength: 160, required: true, value: a ? a.title : '', 'aria-label': 'Title'});
 const cl = clientSelect(a ? a.client : (F.client && F.client !== 'shared' ? Number(F.client) : null), S.whole, 'Client');
 const folder = h('input', {type: 'text', maxlength: 60, value: a ? a.folder : '', list: 'it-folders', placeholder: 'For example Network, Onboarding', 'aria-label': 'Folder'});
 const tags = h('input', {type: 'text', value: a ? a.tags.join(' ') : '', placeholder: 'printers vpn', 'aria-label': 'Tags'});
 const body = h('textarea', {rows: 18, maxlength: 100000, class: 'it-body', 'aria-label': 'Text', placeholder: '# Heading\nPlain text. - for a list, 1. for steps, ``` for a code block, `code`, **bold**.\nKeep passwords on the Passwords tab, not here.'}, a ? a.body : '');
 const f = h('form', {class: 'it-form', onsubmit: e => {
  e.preventDefault();
  act(msg, {action: 'article_save', id: a ? a.id : undefined, client: cl.value === '' ? null : Number(cl.value), title: title.value, folder: folder.value, tags: tags.value, body: body.value},
   r => { article = r.id; editing = null; });
 }},
  h('datalist', {id: 'it-folders'}, ...S.folders.map(x => h('option', {value: x}))),
  h('div', {class: 'it-row'}, field('Title', title, true)),
  h('div', {class: 'it-row'}, field('Client', cl), field('Folder', folder), field('Tags', tags)),
  field('Text', body, true),
  h('div', {class: 'it-actions'}, h('button', {class: 'button', type: 'submit', text: a ? 'Save' : 'Add article'}),
   h('button', {class: 'button secondary', type: 'button', text: 'Cancel', onclick: () => { editing = null; dirty = false; render(); }})));
 return f;
}
function articleList() {
 const rows = (found || S.articles).filter(a => matchClient(a.client) && (found || matchText(a.title, a.folder, a.tags.join(' '), a.excerpt)));
 if (!rows.length) return h('p', {class: 'it-none', text: found ? 'No article contains every word of "' + searching + '".' : S.articles.length ? 'Nothing matches the filter.' : 'Nothing written down yet.'});
 const groups = new Map();
 for (const a of rows) { const k = a.pinned && !found ? '★ Pinned' : (a.folder || 'No folder'); if (!groups.has(k)) groups.set(k, []); groups.get(k).push(a); }
 return h('div', {class: 'it-list'}, ...[...groups].map(([k, xs]) => h('div', {class: 'it-group'}, h('h3', {text: k}),
  ...xs.map(a => h('button', {type: 'button', class: 'it-item' + (a.id === article ? ' it-sel' : ''), onclick: () => { article = a.id; editing = null; render(); load(); }},
   h('b', {text: a.title}), h('span', {class: 'it-chip' + (a.client === null ? ' it-shared' : ''), text: clientName(a.client)}),
   h('small', {text: a.excerpt || ''}))))));
}
function articleView(msg) {
 if (editing === 'article:new') return panel('New article', 'Shared articles form the knowledge base every client\'s technicians can read; client documents are seen only by people who cover that client.', msg, articleForm(null, msg));
 const a = S.article && S.article.id === article ? S.article : null;
 if (!article) return panel('Knowledge base', null, msg, h('p', {class: 'it-none', text: 'Pick an article on the left' + (canDocs() ? ', or add one.' : '.')}));
 if (!a) return panel('Article', null, msg, h('p', {class: 'it-none', text: 'Loading…'}));
 if (editing === 'article:' + a.id) return panel('Edit article', null, msg, articleForm(a, msg));
 const edit = canDocs() && a.can_edit;
 const tools = edit ? h('div', {class: 'it-actions', 'data-hx-change': true},
  h('button', {type: 'button', class: 'button secondary', text: 'Edit', onclick: () => { editing = 'article:' + a.id; render(); }}),
  h('button', {type: 'button', class: 'button secondary', text: a.pinned ? 'Unpin' : 'Pin', onclick: () => act(msg, {action: 'article_pin', id: a.id, pinned: !a.pinned})}),
  h('button', {type: 'button', class: 'button secondary it-danger', text: 'Delete', onclick: () => { if (confirmed('Delete "' + a.title + '" and its earlier versions?')) act(msg, {action: 'article_delete', id: a.id}, () => { article = null; }); }})) : null;
 const hist = a.revisions.length ? h('details', {class: 'it-history'}, h('summary', {text: 'Earlier versions (' + a.revisions.length + ')'}),
  h('ul', {}, ...a.revisions.map(v => h('li', {}, `${when(v.at)} · ${who(v.actor)} · ${v.title} (${v.size} characters) `,
   edit ? h('button', {type: 'button', class: 'button secondary it-small', 'data-hx-change': true, text: 'Restore', onclick: () => { if (confirmed('Restore the version of ' + when(v.at) + '? The current text is kept as an earlier version.')) act(msg, {action: 'article_restore', id: a.id, revision: v.id}); }}) : null)))) : null;
 return h('article', {class: 'panel it-panel it-article'},
  h('div', {class: 'it-head'}, h('div', {}, h('div', {class: 'it-eyebrow', text: [clientName(a.client), a.folder].filter(Boolean).join(' / ')}), h('h2', {text: a.title}),
   h('p', {text: `Changed ${when(a.updated)} by ${who(a.updated_by)}` + (a.tags.length ? ' · ' + a.tags.map(t => '#' + t).join(' ') : '')})), msg),
  tools, h('div', {class: 'it-doc'}, rich(a.body)), hist);
}
function docsTab(msg) {
 const add = canDocs() ? h('button', {type: 'button', class: 'button', 'data-hx-change': true, text: 'New article', onclick: () => { editing = 'article:new'; article = null; render(); }}) : null;
 return h('div', {class: 'it-split'}, h('aside', {class: 'panel it-panel it-side'}, h('div', {class: 'it-actions'}, add), articleList()), articleView(msg));
}

// ------------------------------------------------------------ checklists
function templateForm(t, msg) {
 const name = h('input', {type: 'text', maxlength: 160, required: true, value: t ? t.name : '', 'aria-label': 'Checklist name'});
 const cl = clientSelect(t ? t.client : null, S.whole, 'Client');
 const desc = h('input', {type: 'text', maxlength: 500, value: t ? t.description : '', 'aria-label': 'Description'});
 const steps = h('textarea', {rows: 10, 'aria-label': 'Steps', placeholder: 'One step per line, up to 100.\nCreate the user in Active Directory\nAdd the licence\nSet up the laptop'}, t ? t.steps.join('\n') : '');
 return h('form', {class: 'it-form', onsubmit: e => {
  e.preventDefault();
  act(msg, {action: 'template_save', id: t ? t.id : undefined, client: cl.value === '' ? null : Number(cl.value), name: name.value, description: desc.value, steps: steps.value.split('\n')}, () => { editing = null; });
 }},
  h('div', {class: 'it-row'}, field('Name', name, true), field('Client', cl)),
  field('Description', desc, true), field('Steps', steps, true),
  h('div', {class: 'it-actions'}, h('button', {class: 'button', type: 'submit', text: t ? 'Save checklist' : 'Add checklist'}),
   h('button', {class: 'button secondary', type: 'button', text: 'Cancel', onclick: () => { editing = null; dirty = false; render(); }})));
}
function startForm(t, msg) {
 const cl = clientSelect(t.client !== null ? t.client : (F.client && F.client !== 'shared' ? Number(F.client) : null), false, 'Client');
 if (t.client !== null) cl.disabled = true;
 const devWrap = h('span');
 const redraw = () => devWrap.replaceChildren(deviceSelect(Number(cl.value), F.device));
 cl.addEventListener('change', redraw); redraw();
 const title = h('input', {type: 'text', maxlength: 160, value: t.name, 'aria-label': 'Title'});
 return h('form', {class: 'it-form', onsubmit: e => {
  e.preventDefault();
  const dev = devWrap.querySelector('select').value;
  act(msg, {action: 'run_start', template: t.id, client: Number(cl.value), device: dev, title: title.value}, r => { run = r.id; editing = null; });
 }},
  h('div', {class: 'it-row'}, field('Title', title, true), field('Client', cl), field('Device (optional)', devWrap)),
  h('div', {class: 'it-actions'}, h('button', {class: 'button', type: 'submit', text: 'Start'}),
   h('button', {class: 'button secondary', type: 'button', text: 'Cancel', onclick: () => { editing = null; render(); }})));
}
function runView(msg) {
 const r = S.run && S.run.id === run ? S.run : null;
 if (!r) return null;
 const work = canDocs() && r.can_work;
 return panel(r.title, `${clientName(r.client)}${r.device ? ' · ' + r.device : ''} · started ${when(r.started)} by ${who(r.started_by)} · ${r.done} of ${r.total} done` + (r.finished ? ' · finished ' + when(r.finished) : ''), msg,
  h('ol', {class: 'it-steps'}, ...r.steps.map((s, i) => h('li', {class: s.done ? 'it-done' : null},
   h('label', {class: 'it-check'}, h('input', {type: 'checkbox', checked: s.done, disabled: !work, onchange: e => act(msg, {action: 'run_tick', id: r.id, step: i, done: e.target.checked})}), h('span', {text: s.text})),
   s.done ? h('small', {text: ` ${who(s.by)}, ${when(s.at)}`}) : null))),
  work ? h('div', {class: 'it-actions', 'data-hx-change': true},
   h('button', {type: 'button', class: 'button secondary', text: 'Close', onclick: () => { run = null; render(); }}),
   h('button', {type: 'button', class: 'button secondary it-danger', text: 'Delete run', onclick: () => { if (confirmed('Delete this checklist run and its ticks?')) act(msg, {action: 'run_delete', id: r.id}, () => { run = null; }); }})) :
   h('button', {type: 'button', class: 'button secondary', text: 'Close', onclick: () => { run = null; render(); }}));
}
function bar(r) {
 const i = h('i');
 i.style.width = (r.total ? Math.round(100 * r.done / r.total) : 0) + '%';
 return h('span', {class: 'it-bar', title: `${r.done} of ${r.total}`}, i);
}
function checklistsTab(msg) {
 const runs = S.runs.filter(r => matchClient(r.client) && (!F.device || r.device === F.device) && matchText(r.title, r.device));
 const tpls = S.templates.filter(t => (F.client === '' || t.client === null || matchClient(t.client)) && matchText(t.name, t.description));
 const runTable = runs.length ? h('div', {class: 'it-tablewrap'}, h('table', {class: 'it-table'},
  h('thead', {}, h('tr', {}, ...['Checklist', 'Client', 'Device', 'Progress', 'Started', 'Last tick'].map(x => h('th', {text: x})))),
  h('tbody', {}, ...runs.map(r => h('tr', {class: 'it-trow' + (r.id === run ? ' it-sel' : ''), tabindex: 0, onclick: () => { run = r.id; render(); load(); }, onkeydown: e => { if (e.key === 'Enter') { run = r.id; render(); load(); } }},
   h('td', {}, h('b', {text: r.title})), h('td', {text: clientName(r.client)}), h('td', {text: r.device || '—'}),
   h('td', {}, bar(r), r.finished ? ' Finished' : ` ${r.done}/${r.total}`),
   h('td', {text: `${when(r.started)} · ${who(r.started_by)}`}), h('td', {text: when(r.updated)})))))) : h('p', {class: 'it-none', text: 'No checklist runs' + (F.client || F.device ? ' for this filter.' : ' yet. Start one from a checklist below.')});
 const tplCards = tpls.map(t => {
  if (editing === 'template:' + t.id) return h('div', {class: 'it-card'}, templateForm(t, msg));
  if (editing === 'start:' + t.id) return h('div', {class: 'it-card'}, h('b', {text: 'Start ' + t.name}), startForm(t, msg));
  return h('div', {class: 'it-card'}, h('div', {class: 'it-card-head'}, h('b', {text: t.name}), h('span', {class: 'it-chip' + (t.client === null ? ' it-shared' : ''), text: clientName(t.client)})),
   t.description ? h('p', {class: 'it-muted', text: t.description}) : null,
   h('p', {class: 'it-muted', text: `${t.steps.length} step${t.steps.length === 1 ? '' : 's'} · changed ${when(t.updated)} by ${who(t.updated_by)}`}),
   canDocs() ? h('div', {class: 'it-actions', 'data-hx-change': true},
    h('button', {type: 'button', class: 'button', text: 'Start', onclick: () => { editing = 'start:' + t.id; render(); }}),
    t.can_edit ? h('button', {type: 'button', class: 'button secondary', text: 'Edit', onclick: () => { editing = 'template:' + t.id; render(); }}) : null,
    t.can_edit ? h('button', {type: 'button', class: 'button secondary it-danger', text: 'Delete', onclick: () => { if (confirmed('Delete the checklist "' + t.name + '"? Runs already started keep their steps.')) act(msg, {action: 'template_delete', id: t.id}); }}) : null) : null);
 });
 return [
  runView(msg),
  panel('Checklist runs', 'Every tick is saved with who ticked it and when, so the work can be handed over half-way.', run ? null : msg, runTable),
  panel('Checklists', 'Templates for recurring work: onboarding, offboarding, a new server, a site visit. Shared checklists can be started for any client.', null,
   canDocs() ? (editing === 'template:new' ? h('div', {class: 'it-card'}, templateForm(null, msg)) : h('div', {class: 'it-actions', 'data-hx-change': true}, h('button', {type: 'button', class: 'button', text: 'New checklist', onclick: () => { editing = 'template:new'; render(); }}))) : null,
   tplCards.length ? h('div', {class: 'it-cards'}, tplCards) : h('p', {class: 'it-none', text: 'No checklists yet.'}))];
}

// ------------------------------------------------------------ passwords
function generate(n) {
 const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+-=?@_';
 const out = [], buf = new Uint8Array(1);
 while (out.length < n) { crypto.getRandomValues(buf); if (buf[0] < 256 - (256 % chars.length)) out.push(chars[buf[0] % chars.length]); }
 return out.join('');
}
async function reveal(p, msg, copy) {
 msg.textContent = copy ? 'Copying…' : 'Asking the server…'; msg.className = 'it-msg';
 try {
  let v = revealed.get(p.id);
  if (!v || v.until < Date.now()) { const r = await post({action: 'password_reveal', id: p.id}); v = {value: r.password, until: Date.now() + SHOW_SECONDS * 1000}; revealed.set(p.id, v); }
  if (copy) {
   await navigator.clipboard.writeText(v.value);
   msg.textContent = `Copied the password of "${p.title}". The reveal is in the audit log.`;
   if (!v.shown) revealed.delete(p.id);   // copied, not shown: nothing stays on screen
  } else { v.shown = true; msg.textContent = `Shown for ${SHOW_SECONDS} seconds. The reveal is in the audit log.`; }
  setTimeout(() => { revealed.delete(p.id); if (location.hash === '#itdocs' && view === 'passwords' && !editing) render(); }, SHOW_SECONDS * 1000);
  load(true); render();
 } catch (e) { msg.textContent = e.message; msg.className = 'it-msg it-bad'; }
}
async function copyText(text, msg, what) {
 try { await navigator.clipboard.writeText(text); msg.textContent = 'Copied the ' + what + '.'; msg.className = 'it-msg'; }
 catch (e) { msg.textContent = 'The browser did not allow copying.'; msg.className = 'it-msg it-bad'; }
}
function passwordForm(p, msg) {
 const title = h('input', {type: 'text', maxlength: 160, required: true, value: p ? p.title : '', placeholder: 'For example FS01 local administrator', 'aria-label': 'Title'});
 const cl = clientSelect(p ? p.client : (F.client && F.client !== 'shared' ? Number(F.client) : null), S.whole, 'Client');
 const devWrap = h('span');
 const redraw = () => devWrap.replaceChildren(deviceSelect(cl.value === '' ? -1 : Number(cl.value), p ? p.device : F.device));
 cl.addEventListener('change', redraw); redraw();
 const user = h('input', {type: 'text', maxlength: 200, value: p ? p.username : '', autocomplete: 'off', 'aria-label': 'User name'});
 const url = h('input', {type: 'text', maxlength: 2000, value: p ? p.url : '', placeholder: 'https://fs01.example.com', 'aria-label': 'Address'});
 const pw = h('input', {type: 'password', maxlength: 1024, autocomplete: 'new-password', placeholder: p ? 'Leave empty to keep the current password' : '', 'aria-label': 'Password', required: !p});
 const show = h('button', {type: 'button', class: 'button secondary it-small', text: 'Show', onclick: () => { pw.type = pw.type === 'password' ? 'text' : 'password'; show.textContent = pw.type === 'password' ? 'Show' : 'Hide'; }});
 const gen = h('button', {type: 'button', class: 'button secondary it-small', text: 'Generate', onclick: () => { pw.value = generate(20); pw.type = 'text'; show.textContent = 'Hide'; dirty = true; }});
 const rotate = h('input', {type: 'number', min: 0, max: 3650, step: 1, value: p ? String(p.rotate_days || '') : '', placeholder: 'Never', 'aria-label': 'Rotate every (days)'});
 const notes = h('textarea', {rows: 4, maxlength: 4000, 'aria-label': 'Notes'}, p ? p.notes : '');
 return h('form', {class: 'it-form', autocomplete: 'off', onsubmit: e => {
  e.preventDefault();
  act(msg, {action: 'password_save', id: p ? p.id : undefined, client: cl.value === '' ? null : Number(cl.value), device: devWrap.querySelector('select').value,
   title: title.value, username: user.value, url: url.value, password: pw.value || undefined, rotate_days: Number(rotate.value) || 0, notes: notes.value},
   () => { editing = null; if (p) revealed.delete(p.id); });
 }},
  h('div', {class: 'it-row'}, field('Title', title, true), field('Client', cl), field('Device (optional)', devWrap)),
  h('div', {class: 'it-row'}, field('User name', user), field('Address (optional)', url, true)),
  h('div', {class: 'it-row'}, h('label', {class: 'it-wide'}, 'Password', h('span', {class: 'it-inline'}, pw, show, gen)), field('Rotate every (days)', rotate)),
  field('Notes (not encrypted: no secrets here)', notes, true),
  h('div', {class: 'it-actions'}, h('button', {class: 'button', type: 'submit', text: p ? 'Save' : 'Add password'}),
   h('button', {class: 'button secondary', type: 'button', text: 'Cancel', onclick: () => { editing = null; dirty = false; render(); }})));
}
function passwordsTab(msg) {
 const rows = S.passwords.filter(p => matchClient(p.client) && (!F.device || p.device === F.device) && matchText(p.title, p.username, p.url, p.device, p.notes));
 const sub = 'Encrypted on the server. A password is shown only when you ask, for ' + SHOW_SECONDS + ' seconds, and every reveal is written to the audit log first.' +
  (S.reveal_approval ? ' Your role needs a second person\'s approval to reveal a password.' : '') + (S.can_reveal || readOnly() ? '' : ' Your role cannot reveal passwords.');
 const body = rows.map(p => {
  if (editing === 'password:' + p.id) return h('tr', {}, h('td', {colspan: 7}, passwordForm(p, msg)));
  const v = revealed.get(p.id);
  const shown = v && v.shown && v.until > Date.now();
  const reveal_ = p.can_reveal && !readOnly();
  return h('tr', {class: p.due ? 'it-due' : null},
   h('td', {}, h('b', {text: p.title}), p.notes ? h('div', {class: 'it-muted it-notes', text: p.notes}) : null),
   h('td', {}, clientName(p.client), p.device ? h('div', {class: 'it-muted', text: p.device}) : null),
   h('td', {}, p.username ? h('span', {class: 'it-inline'}, h('code', {text: p.username}), h('button', {type: 'button', class: 'button secondary it-small', title: 'Copy user name', text: 'Copy', onclick: () => copyText(p.username, msg, 'user name')})) : '—'),
   h('td', {}, shown ? h('code', {class: 'it-secret', text: v.value}) : h('span', {class: 'it-dots', text: p.has_password ? '••••••••••' : 'none'}),
    reveal_ ? h('span', {class: 'it-inline'},
     h('button', {type: 'button', class: 'button secondary it-small', text: shown ? 'Hide' : 'Reveal', onclick: () => { if (shown) { revealed.delete(p.id); render(); } else reveal(p, msg, false); }}),
     h('button', {type: 'button', class: 'button secondary it-small', text: 'Copy', onclick: () => reveal(p, msg, true)})) : null),
   h('td', {}, p.url && /^https?:\/\//i.test(p.url) ? h('a', {href: p.url, target: '_blank', rel: 'noopener noreferrer', text: p.url.replace(/^https?:\/\//i, '').slice(0, 40)}) : (p.url || '—')),
   h('td', {}, `Changed ${when(p.changed)}`, p.due ? h('div', {}, h('span', {class: 'it-chip it-warn', text: 'Due for rotation'})) : p.rotate_days ? h('div', {class: 'it-muted', text: 'Rotate every ' + p.rotate_days + ' days'}) : null,
    h('div', {class: 'it-muted', text: p.revealed ? `Last revealed ${when(p.revealed)} by ${who(p.revealed_by)} (${p.reveals}×)` : 'Never revealed'})),
   h('td', {}, canPw() && p.can_edit ? h('span', {class: 'it-inline', 'data-hx-change': true},
    h('button', {type: 'button', class: 'button secondary it-small', text: 'Edit', onclick: () => { editing = 'password:' + p.id; render(); }}),
    h('button', {type: 'button', class: 'button secondary it-small it-danger', text: 'Delete', onclick: () => { if (confirmed('Delete the password "' + p.title + '"? It cannot be recovered.')) act(msg, {action: 'password_delete', id: p.id}); }})) : null));
 });
 return panel('Passwords', sub, msg,
  canPw() ? (editing === 'password:new' ? h('div', {class: 'it-card'}, passwordForm(null, msg)) : h('div', {class: 'it-actions', 'data-hx-change': true}, h('button', {type: 'button', class: 'button', text: 'Add password', onclick: () => { editing = 'password:new'; render(); }}))) : null,
  rows.length ? h('div', {class: 'it-tablewrap'}, h('table', {class: 'it-table'}, h('thead', {}, h('tr', {}, ...['Title', 'Client', 'User name', 'Password', 'Address', 'Rotation and use', ''].map(x => h('th', {text: x})))), h('tbody', {}, body)))
   : h('p', {class: 'it-none', text: S.passwords.length ? 'Nothing matches the filter.' : 'No passwords stored yet.'}));
}

// ------------------------------------------------------------ page
async function runSearch() {
 const q = F.q.trim();
 if (view !== 'docs' || q.length < 2) { found = null; searching = ''; return; }
 try {
  const r = await fetch('/api/itdocs/search?q=' + encodeURIComponent(q), {cache: 'no-store', credentials: 'same-origin'});
  if (!r.ok) throw Error();
  const j = await r.json();
  if (j.query.trim() === F.q.trim()) { found = j.articles; searching = q; }
 } catch (e) { found = null; }
 render();
}
let searchTimer = null;
function filters() {
 const cl = h('select', {'aria-label': 'Client filter', onchange: e => { F.client = e.target.value; F.device = ''; render(); }},
  h('option', {value: '', text: 'All clients'}), h('option', {value: 'shared', text: 'Shared only'}), ...S.clients.map(c => h('option', {value: String(c.id), text: c.name})));
 cl.value = F.client;
 const q = h('input', {type: 'search', placeholder: view === 'docs' ? 'Search every article' : view === 'passwords' ? 'Search titles, user names, devices' : 'Search checklists', value: F.q, 'aria-label': 'Search',
  oninput: e => { F.q = e.target.value; clearTimeout(searchTimer); searchTimer = setTimeout(() => { if (view === 'docs') runSearch(); else render(); }, 250); }});
 return h('div', {class: 'it-filters'}, cl, q,
  F.device ? h('span', {class: 'it-chip'}, 'Device ' + F.device + ' ', h('button', {type: 'button', class: 'it-x', 'aria-label': 'Clear the device filter', text: '×', onclick: () => { F.device = ''; render(); }})) : null);
}
function render() {
 const root = $('it-root'), live = $('it-live');
 if (!root) return;
 if (live) {
  live.textContent = !S ? (failed ? 'Unavailable' : 'Loading…') : [plural(S.counts.articles, 'article'), plural(S.counts.open_runs, 'open checklist'), plural(S.counts.passwords, 'password')].join(' · ') + (S.counts.due ? ` · ${S.counts.due} due for rotation` : '');
  live.className = 'af-tag ' + (!S ? (failed ? 'af-warn' : '') : S.counts.due ? 'af-warn' : 'af-good');
 }
 if (!S) { root.replaceChildren(h('div', {class: 'empty', text: failed ? 'IT documentation is unavailable. Check hyperx-rmm-ops.service.' : 'Loading…'})); return; }
 const msg = h('span', {class: 'it-msg', role: 'status'});
 const tabs = [['docs', 'Knowledge base & client docs'], ['checklists', 'Checklists'], ['passwords', 'Passwords']];
 const bar = h('div', {class: 'it-tabs', role: 'tablist'}, ...tabs.map(([k, l]) => h('button', {type: 'button', role: 'tab', 'aria-selected': String(view === k), class: 'it-tab' + (view === k ? ' it-on' : ''), text: l,
  onclick: () => { view = k; editing = null; found = null; render(); if (k === 'docs') runSearch(); }})));
 const parts = view === 'checklists' ? checklistsTab(msg) : view === 'passwords' ? [passwordsTab(msg)] : [docsTab(msg)];
 root.replaceChildren(bar, filters(), ...[].concat(parts).filter(Boolean));
}
function onRoute() { if (location.hash === '#itdocs') { dirty = false; render(); load(); } else revealed.clear(); }
window.hxITDocs = {get data() { return S; }, reload: load,
 device(name) { F.device = String(name || '').toUpperCase(); const cl = S && S.devices[F.device]; F.client = cl ? String(cl) : ''; view = 'passwords'; editing = null; location.hash = '#itdocs'; render(); }};
function init() {
 window.addEventListener('hashchange', onRoute);
 window.addEventListener('hx-role', () => { if (location.hash === '#itdocs') render(); });
 document.addEventListener('visibilitychange', () => { if (document.hidden) { revealed.clear(); if (location.hash === '#itdocs' && view === 'passwords') render(); } });
 load();
 const root = $('it-root');
 if (root) root.addEventListener('input', e => { if (e.target.closest('form')) dirty = true; });
 setInterval(() => { if (!document.hidden) load(true); }, 60000);
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
