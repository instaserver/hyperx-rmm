/* HX PSA 1.0: Tickets (#tickets). Built-in tickets per client with time entries and SLA timers, the monthly billing
 * summary per client, and SLA plans and rates. Data: GET /api/psa (hxpsa.snapshot), GET /api/psa/billing?month=,
 * changes: POST /api/psa. The sidebar badge counts tickets past an SLA target. */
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
const PRIO = {urgent: 'Urgent', high: 'High', normal: 'Normal', low: 'Low'};
const STATUS = {new: 'New', open: 'Open', waiting: 'Waiting on customer', resolved: 'Resolved', closed: 'Closed'};
const SLA = {met: 'Met', breached: 'Breached', running: 'Running', at_risk: 'At risk', paused: 'Paused'};
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
let dirty = false, S = null, failed = false, failMsg = '', view = 'tickets', picked = null, showAll = false, opening = false, bill = null, billMonth = '';
const F = {q: '', client: '', status: 'active', mine: false};
const readOnly = () => typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true;
const canWork = () => !!(S && S.can_work) && !readOnly();
const canSettings = () => !!(S && S.can_settings) && !readOnly();
const dur = m => { m = Math.round(m || 0); const hh = Math.floor(m / 60), mm = m % 60; return hh ? (mm ? `${hh}h ${mm}m` : `${hh}h`) : `${mm}m`; };
const when = t => t ? new Date(t * 1000).toLocaleString() : '—';
const short = t => { if (!t) return '—'; const d = new Date(t * 1000), now = new Date(); return d.toDateString() === now.toDateString() ? d.toLocaleTimeString([], {hour: '2-digit', minute: '2-digit'}) : d.toLocaleDateString([], {month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'}); };
const money = (cents, cur) => { try { return new Intl.NumberFormat(undefined, {style: 'currency', currency: cur || 'USD'}).format((cents || 0) / 100); } catch (e) { return ((cents || 0) / 100).toFixed(2) + ' ' + cur; } };
const clientById = id => S && S.clients.find(c => c.id === id);
const today = () => { const d = new Date(); return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'); };

async function load(quiet) {
 try {
  const q = new URLSearchParams();
  if (showAll) q.set('status', 'all');
  if (picked) q.set('ticket', String(picked));
  const r = await fetch('/api/psa?' + q, {cache: 'no-store', credentials: 'same-origin'});
  if (!r.ok) { let j = {}; try { j = await r.json(); } catch (x) { /* not JSON */ } throw Error(j.error || 'The server answered ' + r.status); }
  S = await r.json(); failed = false; failMsg = '';
 } catch (e) { failed = true; failMsg = e.message || ''; }
 badge();
 // The minute refresh never redraws over something being typed.
 if (location.hash === '#tickets' && !(quiet && (dirty || opening || ($('tk-root') && $('tk-root').contains(document.activeElement) && document.activeElement.matches('input,textarea,select'))))) render();
}
async function post(body) {
 const r = await fetch('/api/psa', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json', 'X-HX-PSA': '1'}, body: JSON.stringify(body)});
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (!r.ok) throw Error(j.error || 'The change was not saved (' + r.status + ')');
 return j;
}
async function act(msg, body, done) {
 msg.textContent = 'Saving…'; msg.className = 'tk-msg';
 try { const r = await post(body); dirty = false; if (done) done(r); await load(); }
 catch (e) { msg.textContent = e.message; msg.className = 'tk-msg tk-bad'; }
}
function badge() {
 const b = $('hx-psa-badge');
 if (!b) return;
 const n = S && S.counts ? S.counts.breached : 0;
 b.hidden = !n; b.textContent = n ? String(n) : '';
 b.title = n ? `${n} ticket${n === 1 ? '' : 's'} past an SLA target` : '';
}
function chip(t, which) {
 const s = t.sla[which];
 const label = (which === 'response' ? 'Response ' : 'Resolve ') + SLA[s.state];
 const tip = `${which === 'response' ? 'First response' : 'Resolution'} target ${dur(s.target)}, used ${dur(s.used)}` + (s.due ? `, due ${when(s.due)}` : '');
 return h('span', {class: 'tk-sla tk-' + s.state, title: tip}, label, s.due && s.state !== 'paused' ? h('small', {text: ' · ' + short(s.due)}) : null);
}

// ------------------------------------------------------------ tickets
function openForm(msg) {
 const clients = S.clients;
 const cl = h('select', {'aria-label': 'Client', required: true}, ...clients.map(c => h('option', {value: String(c.id), text: c.name})));
 const site = h('select', {'aria-label': 'Site'});
 const dev = h('input', {type: 'text', maxlength: 63, placeholder: 'Device (optional), e.g. FS01', list: 'tk-devices', 'aria-label': 'Device'});
 const list = h('datalist', {id: 'tk-devices'});
 const fill = () => {
  const c = clientById(Number(cl.value));
  site.replaceChildren(h('option', {value: '', text: 'No site'}), ...(c ? c.sites : []).map(s => h('option', {value: String(s.id), text: s.name})));
  list.replaceChildren(...Object.keys(S.devices).filter(d => S.devices[d] === Number(cl.value)).sort().map(d => h('option', {value: d})));
 };
 if (F.client) cl.value = F.client;
 cl.addEventListener('change', fill); fill();
 dev.addEventListener('change', () => { const c = S.devices[dev.value.toUpperCase()]; if (c && String(c) !== cl.value) { cl.value = String(c); fill(); } });
 const subject = h('input', {type: 'text', maxlength: 160, required: true, placeholder: 'Subject, e.g. Printer on the second floor is offline', 'aria-label': 'Subject'});
 const prio = h('select', {'aria-label': 'Priority'}, ...S.priorities.map(p => h('option', {value: p, text: PRIO[p], selected: p === 'normal'})));
 prio.value = 'normal';
 const who = h('input', {type: 'text', maxlength: 120, placeholder: 'Assignee', value: S.user || '', 'aria-label': 'Assignee'});
 const ext = h('input', {type: 'text', maxlength: 80, placeholder: 'External ticket (optional), e.g. OPS-12', 'aria-label': 'External ticket'});
 const desc = h('textarea', {rows: 4, maxlength: 8000, placeholder: 'What happened, who reported it, what was tried', 'aria-label': 'Description'});
 const f = h('form', {class: 'tk-form', 'data-hx-change': true},
  h('div', {class: 'tk-row'}, h('label', {}, 'Client', cl), h('label', {}, 'Site', site), h('label', {}, 'Device', dev, list)),
  h('label', {class: 'tk-wide'}, 'Subject', subject),
  h('div', {class: 'tk-row'}, h('label', {}, 'Priority', prio), h('label', {}, 'Assignee', who), h('label', {}, 'External ticket', ext)),
  h('label', {class: 'tk-wide'}, 'Description', desc),
  h('div', {class: 'tk-actions'}, h('button', {type: 'submit', class: 'button', text: 'Open ticket'}),
   h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: () => { opening = false; render(); }})));
 f.addEventListener('submit', e => {
  e.preventDefault();
  act(msg, {action: 'ticket_open', client: Number(cl.value), site: site.value ? Number(site.value) : null, device: dev.value.trim(),
   subject: subject.value, priority: prio.value, assignee: who.value, external: ext.value, description: desc.value},
  r => { opening = false; picked = r.id; });
 });
 return f;
}
function rowsShown() {
 const q = F.q.toLowerCase();
 return S.tickets.filter(t => (!F.client || String(t.client) === F.client)
  && (F.status === 'active' ? t.status !== 'closed' : F.status === 'all' ? true : F.status === 'breached' ? t.status !== 'resolved' && t.status !== 'closed' && (t.sla.response.state === 'breached' || t.sla.resolve.state === 'breached') : t.status === F.status)
  && (!F.mine || (t.assignee && t.assignee.toLowerCase() === (S.user || '').toLowerCase()))
  && (!q || ('#' + t.id + ' ' + t.subject + ' ' + t.client_name + ' ' + t.device + ' ' + t.assignee + ' ' + t.external).toLowerCase().includes(q)));
}
function ticketsPanel() {
 const msg = h('span', {class: 'tk-msg', role: 'status'});
 const search = h('input', {type: 'search', placeholder: 'Search subject, client, device, assignee', value: F.q, 'aria-label': 'Search tickets'});
 const cl = h('select', {'aria-label': 'Client'}, h('option', {value: '', text: 'All clients'}), ...S.clients.map(c => h('option', {value: String(c.id), text: c.name})));
 cl.value = F.client;
 const st = h('select', {'aria-label': 'Status'}, ...[['active', 'Not closed'], ['breached', 'Past an SLA target'], ['new', 'New'], ['open', 'Open'], ['waiting', 'Waiting on customer'], ['resolved', 'Resolved'], ['closed', 'Closed'], ['all', 'Every ticket']].map(([v, l]) => h('option', {value: v, text: l})));
 st.value = F.status;
 const mine = h('input', {type: 'checkbox', checked: F.mine, 'aria-label': 'Assigned to me'});
 const body = h('tbody');
 const draw = () => {
  const rows = rowsShown();
  body.replaceChildren(...rows.map(t => h('tr', {class: 'tk-trow' + (picked === t.id ? ' tk-sel' : ''), tabindex: 0, onclick: () => pick(t.id), onkeydown: e => { if (e.key === 'Enter') pick(t.id); }},
   h('td', {text: '#' + t.id}),
   h('td', {}, h('b', {text: t.subject}), t.external ? h('small', {class: 'tk-ext', text: ' ' + t.external}) : null),
   h('td', {text: t.client_name}), h('td', {text: t.device || '—'}),
   h('td', {}, h('span', {class: 'tk-prio tk-p-' + t.priority, text: PRIO[t.priority]})),
   h('td', {}, h('span', {class: 'tk-status tk-s-' + t.status, text: STATUS[t.status]})),
   h('td', {text: t.assignee || '—'}),
   h('td', {class: 'tk-slas'}, t.status === 'closed' ? null : chip(t, 'response'), t.status === 'closed' ? null : chip(t, 'resolve')),
   h('td', {text: dur(t.minutes)}), h('td', {text: short(t.updated)}))));
  if (!rows.length) body.append(h('tr', {}, h('td', {colspan: 10, class: 'tk-none', text: S.tickets.length ? 'No ticket matches.' : 'No tickets yet.'})));
 };
 search.addEventListener('input', () => { F.q = search.value; draw(); });
 cl.addEventListener('change', () => { F.client = cl.value; draw(); });
 st.addEventListener('change', async () => { F.status = st.value; const need = ['closed', 'all'].includes(F.status); if (need !== showAll) { showAll = need; await load(); } else draw(); });
 mine.addEventListener('change', () => { F.mine = mine.checked; draw(); });
 draw();
 return h('article', {class: 'panel tk-panel'},
  h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Tickets'}),
   h('p', {text: 'Work per client, with the time spent and the SLA clock. Waiting on customer stops the resolution clock.'}), itsmLine()),
   h('div', {class: 'tk-actions'}, msg, canWork() && !opening ? h('button', {type: 'button', class: 'button', 'data-hx-change': true, text: 'New ticket', onclick: () => { opening = true; render(); }}) : null)),
  opening && canWork() ? openForm(msg) : null,
  h('div', {class: 'tk-filters'}, search, cl, st, h('label', {class: 'tk-check'}, mine, ' Assigned to me')),
  h('div', {class: 'tk-tablewrap'}, h('table', {class: 'tk-table'},
   h('thead', {}, h('tr', {}, ...['#', 'Subject', 'Client', 'Device', 'Priority', 'Status', 'Assignee', 'SLA', 'Time', 'Updated'].map(x => h('th', {text: x})))), body)));
}
async function pick(id) { picked = id; await load(); const d = $('tk-detail'); if (d) d.scrollIntoView({behavior: 'smooth', block: 'start'}); }
function detailPanel() {
 const t = S.ticket;
 if (!picked || !t) return null;
 const msg = h('span', {class: 'tk-msg', role: 'status'});
 const work = canWork();
 const st = h('select', {'aria-label': 'Status', disabled: !work}, ...S.statuses.map(s => h('option', {value: s, text: STATUS[s]})));
 st.value = t.status;
 const pr = h('select', {'aria-label': 'Priority', disabled: !work}, ...S.priorities.map(p => h('option', {value: p, text: PRIO[p]})));
 pr.value = t.priority;
 const who = h('input', {type: 'text', maxlength: 120, value: t.assignee, 'aria-label': 'Assignee', disabled: !work});
 const ext = h('input', {type: 'text', maxlength: 80, value: t.external, 'aria-label': 'External ticket', disabled: !work});
 const upd = h('form', {class: 'tk-row tk-update', 'data-hx-change': true},
  h('label', {}, 'Status', st), h('label', {}, 'Priority', pr), h('label', {}, 'Assignee', who), h('label', {}, 'External ticket', ext),
  work ? h('button', {type: 'submit', class: 'button', text: 'Save'}) : null);
 upd.addEventListener('submit', e => { e.preventDefault(); act(msg, {action: 'ticket_update', id: t.id, status: st.value, priority: pr.value, assignee: who.value, external: ext.value}); });
 const mins = h('input', {type: 'number', min: 0, max: 1440, step: 1, placeholder: 'Minutes', 'aria-label': 'Minutes worked'});
 const day = h('input', {type: 'date', value: today(), 'aria-label': 'Date worked'});
 const billable = h('input', {type: 'checkbox', checked: true, 'aria-label': 'Billable'});
 const note = h('textarea', {rows: 3, maxlength: 8000, placeholder: 'What you did or told the customer', 'aria-label': 'Note'});
 const shared = h('input', {type: 'checkbox', 'aria-label': 'Share with the client in the client portal'}); // HX PORTAL 1.0
 const quick = [15, 30, 60].map(m => h('button', {type: 'button', class: 'button secondary tk-quick', text: '+' + dur(m), onclick: () => { mins.value = String((Number(mins.value) || 0) + m); }}));
 const add = work ? h('form', {class: 'tk-form tk-entry', 'data-hx-change': true},
  h('div', {class: 'tk-row'}, h('label', {}, 'Time worked', h('span', {class: 'tk-inline'}, mins, ...quick)), h('label', {}, 'Date', day), h('label', {class: 'tk-check'}, billable, ' Billable'), h('label', {class: 'tk-check', title: 'People at the client read this note in the client portal. Time is never shown to them.'}, shared, ' Share with the client (portal)')),
  (S.replies || []).length ? h('label', {class: 'tk-wide'}, 'Canned reply', cannedPick(note)) : null,
  h('label', {class: 'tk-wide'}, 'Note', note),
  h('div', {class: 'tk-actions'}, h('button', {type: 'submit', class: 'button', text: 'Add'}))) : null;
 if (add) add.addEventListener('submit', e => { e.preventDefault(); act(msg, {action: 'entry_add', ticket: t.id, minutes: Number(mins.value) || 0, date: day.value, billable: billable.checked, text: note.value, shared: shared.checked}); });
 const me = (S.user || '').toLowerCase();
 const entries = t.entries.length ? h('ul', {class: 'tk-entries'}, ...t.entries.map(e => h('li', {},
  h('div', {class: 'tk-entry-head'}, h('b', {text: e.author.split(' @ ')[0]}), h('span', {class: 'tk-muted', text: ' ' + e.work_date + (e.minutes ? ' · ' + dur(e.minutes) + (e.billable ? ' billable' : ' not billable') : '')}),
   e.from_client ? h('span', {class: 'tk-chip tk-portal', text: 'From the client'}) : e.shared ? h('span', {class: 'tk-chip tk-portal', text: 'Shared with the client'}) : null,
   work && (S.is_admin || e.author.split(' @ ')[0].toLowerCase() === me) ? h('button', {type: 'button', class: 'tk-x', title: 'Delete entry', 'aria-label': 'Delete entry', 'data-hx-change': true,
    onclick: () => { if (confirm('Delete this entry?')) act(msg, {action: 'entry_delete', id: e.id}); }}, '×') : null),
  e.text ? h('p', {class: 'tk-note', text: e.text}) : null))) : h('p', {class: 'tk-none', text: 'No notes or time yet.'});
 const hist = h('details', {class: 'tk-hist'}, h('summary', {text: 'History'}),
  h('ul', {}, ...t.history.map(x => h('li', {}, h('time', {text: when(x.at)}), ' ', h('span', {text: x.actor.split(' @ ')[0]}), ': ', x.what))));
 const site = (clientById(t.client) || {sites: []}).sites.find(s => s.id === t.site);
 return h('article', {class: 'panel tk-panel tk-detail', id: 'tk-detail'},
  h('div', {class: 'hd-panel-head'}, h('div', {},
   h('h2', {text: '#' + t.id + ' ' + t.subject}),
   h('p', {}, t.client_name + (site ? ' · ' + site.name : ''), t.device ? [' · ', h('a', {href: '#device/' + encodeURIComponent(t.device) + '/agents', text: t.device})] : null,
    ' · opened ' + when(t.created) + ' by ' + t.created_by.split(' @ ')[0] + ' · plan ' + t.plan_name)),
   h('div', {class: 'tk-actions'}, msg, h('button', {type: 'button', class: 'button secondary', text: 'Close panel', onclick: () => { picked = null; render(); }}))),
  h('div', {class: 'tk-slas tk-big'}, chip(t, 'response'), chip(t, 'resolve'), h('span', {class: 'tk-muted', text: 'Time logged ' + dur(t.minutes) + ' (' + dur(t.billable_minutes) + ' billable)'})),
  t.merged_into ? h('p', {class: 'tk-desc'}, 'Merged into ', h('a', {href: '#tickets', text: '#' + t.merged_into, onclick: e => { e.preventDefault(); pick(t.merged_into); }}), '.') : null,
  upd,
  t.description ? h('p', {class: 'tk-desc', text: t.description}) : null,
  add, entries, hist, work && !t.merged_into ? mergeForm(t, msg) : null);
}
/* HX PSA 1.1: canned replies and merging a duplicate into another ticket of the same client. */
function cannedPick(note) {
 const sel = h('select', {'aria-label': 'Insert a canned reply'}, h('option', {value: '', text: 'Insert a canned reply…'}), ...(S.replies || []).map(r => h('option', {value: String(r.id), text: r.title})));
 sel.addEventListener('change', () => { const r = (S.replies || []).find(x => String(x.id) === sel.value); if (r) { note.value = note.value ? note.value.replace(/\s*$/, '') + '\n\n' + r.text : r.text; note.focus(); } sel.value = ''; });
 return sel;
}
function mergeForm(t, msg) {
 const same = S.tickets.filter(x => x.id !== t.id && x.client === t.client && !x.merged_into && !['resolved', 'closed'].includes(x.status));
 if (!same.length) return null;
 const into = h('select', {'aria-label': 'Merge into'}, ...same.map(x => h('option', {value: String(x.id), text: '#' + x.id + ' ' + x.subject})));
 const f = h('form', {class: 'tk-row tk-merge', 'data-hx-change': true}, h('label', {}, 'Duplicate of', into), h('button', {type: 'submit', class: 'button secondary', text: 'Merge into it'}));
 f.addEventListener('submit', e => { e.preventDefault(); const to = Number(into.value);
  if (confirm('Merge #' + t.id + ' into #' + to + '? Its notes and time move there and #' + t.id + ' is closed.')) act(msg, {action: 'ticket_merge', id: t.id, into: to}, () => { picked = to; }); });
 return h('details', {class: 'tk-hist'}, h('summary', {text: 'Merge into another ticket'}), f);
}
function repliesPanel(msg, edit) {
 const form = (r) => { const title = h('input', {type: 'text', maxlength: 80, value: r ? r.title : '', 'aria-label': 'Title', required: true});
  const text = h('textarea', {rows: 3, maxlength: 4000, 'aria-label': 'Reply text', required: true}); text.value = r ? r.text : '';
  const f = h('form', {class: 'tk-form', 'data-hx-change': true}, h('label', {}, 'Title', title), h('label', {class: 'tk-wide'}, 'Text', text),
   h('div', {class: 'tk-actions'}, h('button', {type: 'submit', class: 'button', text: 'Save'}),
    r ? h('button', {type: 'button', class: 'button secondary danger', text: 'Delete', onclick: () => { if (confirm('Delete the reply ' + r.title + '?')) act(msg, {action: 'reply_delete', id: r.id}); }}) : null));
  f.addEventListener('submit', e => { e.preventDefault(); act(msg, {action: 'reply_save', ...(r ? {id: r.id} : {}), title: title.value, text: text.value}); });
  return f; };
 return [h('h3', {text: 'Canned replies'}),
  h('p', {class: 'tk-muted', text: 'Texts technicians insert into a note on a ticket. ' + (edit ? '' : 'Changing them needs the Settings permission.')}),
  ...(S.replies || []).map(r => h('details', {class: 'tk-plan'}, h('summary', {}, h('b', {text: r.title})), edit ? form(r) : h('p', {class: 'tk-note', text: r.text}))),
  edit ? h('details', {class: 'tk-plan'}, h('summary', {}, h('b', {text: 'Add a canned reply'})), form(null)) : null];
}

// ------------------------------------------------------------ billing
async function loadBilling(month) {
 billMonth = month;
 try {
  const r = await fetch('/api/psa/billing?month=' + encodeURIComponent(month), {cache: 'no-store', credentials: 'same-origin'});
  const j = await r.json();
  bill = r.ok ? j : {error: j.error || 'Unavailable'};
 } catch (e) { bill = {error: 'Unavailable'}; }
 if (location.hash === '#tickets' && view === 'billing') render();
}
function billingPanel() {
 if (!billMonth) { loadBilling(today().slice(0, 7)); }
 const month = h('input', {type: 'month', value: billMonth, 'aria-label': 'Month'});
 month.addEventListener('change', () => { if (month.value) loadBilling(month.value); });
 const csv = h('a', {class: 'button secondary', href: '/api/psa/billing?format=csv&month=' + encodeURIComponent(billMonth), download: '', text: 'Download CSV'});
 let content;
 if (!bill || bill.month !== billMonth && !bill.error) content = h('p', {class: 'tk-none', text: 'Loading…'});
 else if (bill.error) content = h('p', {class: 'tk-none tk-bad', text: bill.error});
 else if (!bill.clients.length) content = h('p', {class: 'tk-none', text: 'No time logged in this month.'});
 else content = h('div', {class: 'tk-tablewrap'}, h('table', {class: 'tk-table tk-bill'},
  h('thead', {}, h('tr', {}, ...['Client', 'Tickets', 'Billable', 'Not billable', 'Contract', 'Charged', 'Rate / hour', 'Amount'].map(x => h('th', {text: x})))),
  h('tbody', {}, ...bill.clients.map(c => [
   h('tr', {}, h('td', {}, h('b', {text: c.name}), c.by_tech.length ? h('small', {class: 'tk-muted', text: ' ' + c.by_tech.map(t => t.name + ' ' + dur(t.minutes)).join(', ')}) : null),
    h('td', {text: c.tickets}), h('td', {text: dur(c.billable_minutes)}), h('td', {text: dur(c.non_billable_minutes)}),
    h('td', {text: c.contract_minutes ? dur(c.included_minutes) + ' of ' + dur(c.contract_minutes) : '—'}), h('td', {text: dur(c.charged_minutes)}),
    h('td', {text: money(c.rate, bill.currency)}), h('td', {}, h('b', {text: money(c.amount, bill.currency)})))])),
  h('tfoot', {}, h('tr', {}, h('td', {text: 'Total'}), h('td', {}), h('td', {text: dur(bill.total.billable_minutes)}), h('td', {}), h('td', {}), h('td', {}), h('td', {}),
   h('td', {}, h('b', {text: money(bill.total.amount, bill.currency)}))))));
 return h('article', {class: 'panel tk-panel'},
  h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Billing summary'}),
   h('p', {text: `Time worked per client in a month. Billable entries are rounded up to ${bill && bill.rounding ? bill.rounding : 15} minutes; contract hours are included first, the rest is charged at the client's rate. Informational only: HyperX RMM does not issue invoices.`})),
   h('div', {class: 'tk-actions'}, month, csv)),
  content);
}

// ------------------------------------------------------------ plans and rates
function planForm(p, msg) {
 const name = h('input', {type: 'text', maxlength: 60, required: true, value: p ? p.name : '', placeholder: 'Plan name, e.g. Business hours', 'aria-label': 'Plan name'});
 const business = h('input', {type: 'checkbox', checked: p ? p.business : false, 'aria-label': 'Business hours only'});
 const tz = h('input', {type: 'text', maxlength: 64, value: p ? p.tz : (Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'), 'aria-label': 'Time zone'});
 const start = h('input', {type: 'time', value: p ? p.start : '08:00', 'aria-label': 'Start'});
 const end = h('input', {type: 'time', value: p ? p.end : '17:00', 'aria-label': 'End'});
 const days = DAYS.map((d, i) => h('input', {type: 'checkbox', 'data-day': String(i + 1), checked: (p ? p.days : '12345').includes(String(i + 1)), 'aria-label': d}));
 const tg = {};
 const grid = h('table', {class: 'tk-table tk-targets'}, h('thead', {}, h('tr', {}, h('th', {text: 'Priority'}), h('th', {text: 'First response (minutes)'}), h('th', {text: 'Resolution (minutes)'}))),
  h('tbody', {}, ...S.priorities.map(k => {
   const v = p ? p.targets[k] : (S.plans[0] ? S.plans[0].targets[k] : [60, 480]);
   tg[k] = [h('input', {type: 'number', min: 1, max: 525600, value: v[0], 'aria-label': PRIO[k] + ' response'}), h('input', {type: 'number', min: 1, max: 525600, value: v[1], 'aria-label': PRIO[k] + ' resolution'})];
   return h('tr', {}, h('td', {text: PRIO[k]}), h('td', {}, tg[k][0]), h('td', {}, tg[k][1]));
  })));
 const f = h('form', {class: 'tk-form', 'data-hx-change': true},
  h('div', {class: 'tk-row'}, h('label', {}, 'Name', name), h('label', {class: 'tk-check'}, business, ' Count business hours only'), h('label', {}, 'Time zone', tz)),
  h('div', {class: 'tk-row'}, h('label', {}, 'From', start), h('label', {}, 'To', end), h('div', {class: 'tk-days'}, ...days.map((d, i) => h('label', {class: 'tk-check'}, d, ' ' + DAYS[i])))),
  grid, h('div', {class: 'tk-actions'}, h('button', {type: 'submit', class: 'button', text: p ? 'Save plan' : 'Add plan'})));
 f.addEventListener('submit', e => {
  e.preventDefault();
  const targets = {}; for (const k of S.priorities) targets[k] = [Number(tg[k][0].value), Number(tg[k][1].value)];
  act(msg, {action: 'plan_save', id: p ? p.id : undefined, name: name.value, business: business.checked, tz: tz.value.trim(), start: start.value, end: end.value,
   days: days.filter(d => d.checked).map(d => d.dataset.day).join(''), targets});
 });
 return f;
}
function plansPanel() {
 const msg = h('span', {class: 'tk-msg', role: 'status'});
 const edit = canSettings();
 const plans = S.plans.map(p => h('details', {class: 'tk-plan'},
  h('summary', {}, h('b', {text: p.name}), h('span', {class: 'tk-muted', text: ' ' + (p.business ? `${p.days.split('').map(d => DAYS[d - 1]).join(', ')} ${p.start}–${p.end} (${p.tz})` : 'Round the clock') + ' · ' +
   S.priorities.map(k => PRIO[k] + ' ' + dur(p.targets[k][0]) + ' / ' + dur(p.targets[k][1])).join(' · ')})),
  edit ? planForm(p, msg) : null,
  edit && p.id !== 1 ? h('button', {type: 'button', class: 'button secondary danger', 'data-hx-change': true, text: 'Delete plan', onclick: () => { if (confirm('Delete the plan ' + p.name + '?')) act(msg, {action: 'plan_delete', id: p.id}); }}) : null));
 const st = S.settings;
 const cur = h('input', {type: 'text', maxlength: 3, value: st.currency, 'aria-label': 'Currency', disabled: !edit});
 const rate = h('input', {type: 'number', min: 0, step: '0.01', value: (st.default_rate / 100).toFixed(2), 'aria-label': 'Default hourly rate', disabled: !edit});
 const round = h('select', {'aria-label': 'Rounding', disabled: !edit}, ...[1, 5, 6, 10, 15, 30, 60].map(m => h('option', {value: String(m), text: m === 1 ? 'No rounding' : m + ' minutes'})));
 round.value = String(st.rounding);
 const sf = h('form', {class: 'tk-row', 'data-hx-change': true}, h('label', {}, 'Currency', cur), h('label', {}, 'Default rate per hour', rate), h('label', {}, 'Round billable entries up to', round),
  edit ? h('button', {type: 'submit', class: 'button', text: 'Save'}) : null);
 sf.addEventListener('submit', e => { e.preventDefault(); act(msg, {action: 'settings_save', currency: cur.value.toUpperCase(), default_rate: Number(rate.value) || 0, rounding: Number(round.value)}); });
 const terms = h('tbody', {}, ...S.clients.map(c => {
  const pl = h('select', {'aria-label': 'SLA plan for ' + c.name, disabled: !edit}, ...S.plans.map(p => h('option', {value: String(p.id), text: p.name})));
  pl.value = String(c.plan);
  const r = h('input', {type: 'number', min: 0, step: '0.01', placeholder: 'Default', value: c.rate === null ? '' : (c.rate / 100).toFixed(2), 'aria-label': 'Rate for ' + c.name, disabled: !edit});
  const ch = h('input', {type: 'number', min: 0, step: '0.25', value: c.contract_minutes ? String(c.contract_minutes / 60) : '', placeholder: 'None', 'aria-label': 'Contract hours for ' + c.name, disabled: !edit});
  return h('tr', {}, h('td', {text: c.name}), h('td', {}, pl), h('td', {}, r), h('td', {}, ch),
   h('td', {}, edit ? h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'Save', onclick: () => act(msg, {action: 'terms_save', client: c.id, plan: Number(pl.value), rate: r.value === '' ? null : Number(r.value), contract_hours: Number(ch.value) || 0})}) : null));
 }));
 return h('article', {class: 'panel tk-panel'},
  h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'SLA plans and rates'}),
   h('p', {text: edit ? 'Targets per priority, counted round the clock or in business hours. New tickets take their client\'s plan; existing tickets keep theirs.' : 'Changing plans and rates needs the Settings permission.'})), msg),
  h('h3', {text: 'Plans'}), ...plans, edit ? h('details', {class: 'tk-plan'}, h('summary', {}, h('b', {text: 'Add a plan'})), planForm(null, msg)) : null,
  h('h3', {text: 'Clients'}),
  h('div', {class: 'tk-tablewrap'}, h('table', {class: 'tk-table'}, h('thead', {}, h('tr', {}, ...['Client', 'SLA plan', 'Rate per hour', 'Contract hours per month', ''].map(x => h('th', {text: x})))), terms)),
  h('h3', {text: 'Billing'}), sf, ...repliesPanel(msg, edit));
}


// ------------------------------------------------------------ getting started: connect an ITSM (HX TICKETS START 1.0)
// Shown on a fresh install (no ticket yet and no ticketing system connected) and from "Connect an ITSM". The choice
// opens the ticketing wizard of Integrations > Ticketing on that system; "HyperX RMM only" keeps the built-in tickets.
const ITSM = [
 {k: 'jira', name: 'Jira', sub: 'Jira Cloud or Data Center · Jira Service Management',
  need: ['The address of your site, for example https://example.atlassian.net', 'An account e-mail and an API token (Cloud), or a personal access token (Data Center)', 'The key of the project that receives the tickets, for example OPS']},
 {k: 'servicenow', name: 'ServiceNow', sub: 'Incident table · optional assignment group',
  need: ['The address of your instance, for example https://example.service-now.com', 'A user with the itil role, and its password', 'Optionally the assignment group that gets the incidents']},
 {k: 'zendesk', name: 'Zendesk', sub: 'Zendesk Support · API token',
  need: ['The address of your account, for example https://example.zendesk.com', 'The e-mail address of an agent: tickets are created as that agent', 'An API token from Admin Center → Apps and integrations → APIs']},
 {k: 'webhook', name: 'Other system', sub: 'Any ITSM that takes a signed JSON webhook',
  need: ['An https:// address that accepts a POST with JSON', 'A signing secret: HyperX RMM signs every request with HMAC-SHA256', 'An answer with id and url, if you want the ticket number shown here']},
 {k: 'builtin', name: 'HyperX RMM only', sub: 'Built-in tickets, time and SLA timers · no ITSM'},
];
const START_KEY = 'hx-tickets-start';
let itsm = null, itsmAsked = false, starting = false, startStep = 1, startPick = '';
const startDone = () => { try { return localStorage.getItem(START_KEY) === 'done'; } catch (e) { return false; } };
function startFinish() { try { localStorage.setItem(START_KEY, 'done'); } catch (e) { /* private mode */ } starting = false; startStep = 1; }
async function loadItsm() {
 // The ticketing settings live in Integrations (Command service); only administrators may read them.
 itsmAsked = true;
 try {
  const r = await fetch('/updates/command/integrations/api/state', {cache: 'no-store', credentials: 'same-origin', headers: {'X-HX-Integrations': '1'}});
  if (!r.ok) throw Error(String(r.status));
  const t = (await r.json()).tickets || {};
  itsm = {known: true, configured: !!t.configured, provider: t.provider || '', url: t.url || ''};
 } catch (e) { itsm = {known: false, configured: false}; }
 if (location.hash === '#tickets' && !dirty && !opening) render();
}
function showStart() {
 if (starting) return true;
 if (!S || !itsm || itsm.configured || readOnly() || startDone()) return false;
 return S.tickets.length === 0 && !showAll;
}
function logo(k, cls) {
 const s = k === 'builtin' ? null : (typeof window.hxLogo === 'function' ? window.hxLogo(k) : null);
 if (s) { s.setAttribute('class', cls + ' tk-logo-' + k); return s; }
 const n = h('span', {class: cls + ' tk-logo-builtin', 'aria-hidden': 'true'}); n.textContent = 'HX'; return n;
}
function openIntegration(k) {
 // Integrations > Ticketing, with its wizard open on this system's credential step.
 const f = document.querySelector('#int-tickets iframe');
 if (f) f.src = '/updates/command/integrations/?only=tickets&setup=' + encodeURIComponent(k);
 location.hash = '#int-tickets';
}
function startPanel() {
 const pick = ITSM.find(x => x.k === startPick);
 const stepbar = h('div', {class: 'hx-stepbar', 'aria-label': 'Getting started progress'},
  ...['Choose your ticketing system', pick && pick.k === 'builtin' ? 'Get ready' : 'Connect it'].map((l, i) =>
   h('span', {'aria-current': startStep === i + 1 ? 'step' : null, class: startStep > i + 1 ? 'hx-done' : null}, h('b', {text: String(i + 1)}), ' ' + l)));
 let body, footer;
 if (startStep === 1) {
  const next = h('button', {type: 'button', class: 'button', text: 'Next', disabled: !pick, onclick: () => { startStep = 2; render(); }});
  const tiles = ITSM.map(x => h('button', {type: 'button', class: 'hx-os tk-itsm', 'data-itsm': x.k, 'aria-pressed': String(startPick === x.k),
   onclick: () => { startPick = x.k; render(); const b = document.querySelector('.tk-itsm[data-itsm="' + x.k + '"]'); if (b) b.focus(); }, ondblclick: () => { startPick = x.k; startStep = 2; render(); }},
   logo(x.k, 'hx-os-icon tk-itsm-icon'), h('span', {}, h('strong', {text: x.name}), h('small', {text: x.sub})), h('span', {class: 'hx-os-indicator', 'aria-hidden': 'true'})));
  body = h('div', {},
   h('h2', {text: 'Where does your team work its tickets?'}),
   h('p', {text: 'Connect your ITSM and HyperX RMM opens tickets there for Sentinel incidents and vulnerabilities, by hand or automatically. Time, SLA timers and the billing summary stay here either way: note the external ticket number on a ticket and the time still adds up.'}),
   h('div', {class: 'hx-os-grid tk-itsm-grid'}, ...tiles));
  footer = h('div', {class: 'hx-wizard-footer'},
   h('button', {type: 'button', class: 'button secondary', text: 'Skip for now', onclick: () => { startFinish(); render(); }}), next);
 } else if (pick.k === 'builtin') {
  const noClients = !S.clients.length;
  body = h('div', {},
   h('h2', {text: 'Built-in tickets are ready'}),
   h('p', {text: 'No ITSM needed: open tickets per client here, log time against them and watch the SLA clock. You can connect an ITSM later from this page or from Integrations > Ticketing.'}),
   h('ol', {class: 'tk-start-list'},
    h('li', {}, noClients ? [h('b', {text: 'Add a client first. '}), 'Every ticket belongs to a client. ', h('a', {href: '#clients', text: 'Open Clients & sites'})]
     : [h('b', {text: S.clients.length + ' client' + (S.clients.length === 1 ? '' : 's') + ' ready. '}), 'Every ticket belongs to a client.']),
    h('li', {}, h('b', {text: 'Check the SLA plan. '}), `New tickets use the plan of their client (${S.plans.length} plan${S.plans.length === 1 ? '' : 's'} now).`),
    h('li', {}, h('b', {text: 'Set your rates. '}), 'The billing summary uses the default rate unless a client has its own.')));
  footer = h('div', {class: 'hx-wizard-footer'},
   h('button', {type: 'button', class: 'button secondary', text: 'Back', onclick: () => { startStep = 1; render(); }}),
   h('div', {class: 'tk-actions'},
    h('button', {type: 'button', class: 'button secondary', text: 'Review SLA plans & rates', onclick: () => { startFinish(); view = 'plans'; render(); }}),
    canWork() && !noClients ? h('button', {type: 'button', class: 'button', text: 'Open the first ticket', onclick: () => { startFinish(); view = 'tickets'; opening = true; render(); }})
     : h('button', {type: 'button', class: 'button', text: 'Done', onclick: () => { startFinish(); render(); }})));
 } else {
  const admin = itsm && itsm.known;
  body = h('div', {},
   h('div', {class: 'tk-start-head'}, logo(pick.k, 'tk-start-logo'), h('div', {}, h('h2', {text: 'Connect ' + (pick.k === 'webhook' ? 'your ITSM with a webhook' : pick.name)}), h('p', {class: 'tk-muted', text: pick.sub}))),
   h('p', {text: 'Have these ready. The setup on the next page explains where to find each one, tests the connection without creating a ticket, and only then saves it.'}),
   h('ul', {class: 'tk-start-list'}, ...pick.need.map(n => h('li', {text: n}))),
   h('p', {class: 'tk-muted', text: 'The credential is stored on the RMM server only (root, mode 0600) and never goes back to the browser. Creating a ticket writes only to ' + (pick.k === 'webhook' ? 'your system' : pick.name) + '; nothing changes on a device.'}),
   admin ? null : h('p', {class: 'tk-msg tk-bad', text: 'Connecting a ticketing system needs a HyperX RMM administrator. Ask one to open Integrations > Ticketing, or sign in as an administrator.'}));
  footer = h('div', {class: 'hx-wizard-footer'},
   h('button', {type: 'button', class: 'button secondary', text: 'Back', onclick: () => { startStep = 1; render(); }}),
   h('button', {type: 'button', class: 'button', text: 'Open the ' + (pick.k === 'webhook' ? 'webhook' : pick.name) + ' setup', disabled: !admin, onclick: () => { startFinish(); openIntegration(pick.k); }}));
 }
 return h('article', {class: 'hx-wizard panel tk-start', 'aria-label': 'Get started with tickets'}, stepbar, body, footer);
}
function itsmLine() {
 // Under the Tickets heading: which ITSM is connected, or a way to connect one.
 if (!itsm || !itsm.known) return null;
 if (itsm.configured) {
  const p = ITSM.find(x => x.k === itsm.provider);
  return h('p', {class: 'tk-itsm-line'}, logo(itsm.provider, 'tk-itsm-mini'), ' Connected to ' + (p ? (p.k === 'webhook' ? 'a webhook' : p.name) : itsm.provider) + '. Incidents and vulnerabilities open tickets there. ', h('a', {href: '#int-tickets', text: 'Ticketing settings'}));
 }
 return readOnly() ? null : h('p', {class: 'tk-itsm-line'}, 'No ITSM connected. ', h('a', {href: '#tickets', text: 'Connect Jira, ServiceNow, Zendesk or a webhook', onclick: e => { e.preventDefault(); starting = true; startStep = 1; startPick = ''; render(); }}));
}

// ------------------------------------------------------------ page
function render() {
 const root = $('tk-root'), live = $('tk-live');
 if (!root) return;
 if (live) {
  live.textContent = !S ? (failed ? 'Unavailable' : 'Loading…') : `${S.counts.open} open · ${S.counts.breached} past SLA · ${S.counts.at_risk} at risk`;
  live.className = 'af-tag ' + (!S ? (failed ? 'af-warn' : '') : S.counts.breached ? 'af-bad' : S.counts.at_risk ? 'af-warn' : 'af-good');
 }
 if (!S) {
  root.replaceChildren(failed ? h('div', {class: 'empty'}, h('b', {text: 'Tickets are unavailable. '}), failMsg ? h('span', {text: failMsg + '. '}) : null,
   'Check hyperx-rmm-ops.service and the permissions of /var/lib/hyperx-rmm/psa. ', h('button', {type: 'button', class: 'button secondary', text: 'Try again', onclick: () => { failed = false; render(); load(); }}))
   : h('div', {class: 'empty', text: 'Loading…'}));
  return;
 }
 if (!itsmAsked) loadItsm();
 if (showStart()) { root.replaceChildren(startPanel()); return; }
 const tabs = [['tickets', 'Tickets'], S.can_billing ? ['billing', 'Billing'] : null, ['plans', 'SLA plans & rates']].filter(Boolean);
 if (!tabs.some(t => t[0] === view)) view = 'tickets';
 const bar = h('div', {class: 'tk-tabs', role: 'tablist'}, ...tabs.map(([k, l]) => h('button', {type: 'button', role: 'tab', 'aria-selected': String(view === k), class: 'tk-tab' + (view === k ? ' tk-on' : ''), text: l, onclick: () => { view = k; render(); }})));
 const parts = view === 'billing' ? [billingPanel()] : view === 'plans' ? [plansPanel()] : [ticketsPanel(), detailPanel()];
 root.replaceChildren(bar, ...parts.filter(Boolean));
}
function onRoute() { if (location.hash === '#tickets') { dirty = false; itsmAsked = false; render(); load(); } }
window.hxTickets = {get data() { return S; }, reload: load};
function init() {
 window.addEventListener('hashchange', onRoute);
 window.addEventListener('hx-role', () => { if (location.hash === '#tickets') render(); });
 load();
 const root = $('tk-root');
 if (root) root.addEventListener('input', e => { if (e.target.closest('form')) dirty = true; });
 setInterval(() => { if (!document.hidden) load(true); }, 60000);
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
