/* HX HELP 1.0.0: Help requests (#help). Requests people sent from the HyperX Help app on their devices
 * (src/common/hxhelp.py). Data: GET /api/help, screenshots: GET /api/help/screenshot, changes: POST /api/help.
 * Everyone who sees the dashboard reads requests. Replying, notes, taking, states and tickets need the Help requests
 * permission on the request's device; the app's settings need Settings. Text from devices is always shown as text. */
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
let S = null, failed = false, loading = null, sel = null, filter = 'active', query = '', showSettings = false, draft = {};
const ro = () => !S || S.read_only === true || (typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true);
const when = ts => ts ? new Date(ts * 1000).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'}) : '';
const ago = ts => { const s = Math.max(0, Date.now() / 1000 - ts); return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 129600 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' days ago'; };
const stateLabel = k => ((S && S.states.find(x => x.key === k)) || {}).label || k;
const urgencyLabel = k => ((S && S.urgency.find(x => x.key === k)) || {}).label || k;
const FILTERS = [['active', 'Open'], ['new', 'New'], ['mine', 'Mine'], ['resolved', 'Resolved'], ['all', 'All']];

async function load() {
 if (loading) return loading;
 loading = (async () => {
  try {
   const r = await fetch('/api/help', {cache: 'no-store', credentials: 'same-origin'});
   if (!r.ok) throw Error();
   S = await r.json(); failed = false;
  } catch (e) { failed = true; }
  finally { loading = null; }
  badge();
  if (location.hash === '#help') render();
 })();
 return loading;
}
function badge() {
 const b = $('hd-help-badge');
 if (!b) return;
 const n = S ? S.requests.filter(r => r.state === 'new').length : 0;
 b.hidden = !n; b.textContent = n > 99 ? '99+' : String(n);
}
async function post(body) {
 const r = await fetch('/api/help', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json', 'X-HX-Help': '1'}, body: JSON.stringify(body)});
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (!r.ok) throw Error(j.error || (r.status === 403 ? 'Your role cannot make this change' : 'The change was not saved (HTTP ' + r.status + ')'));
 return j;
}
async function act(msg, body, done) {
 msg.textContent = 'Saving…'; msg.className = 'hq-msg';
 try { const j = await post(body); if (done) done(j); msg.textContent = ''; await load(); render(true); }
 catch (e) { msg.textContent = e.message; msg.className = 'hq-msg hq-bad'; }
}

function visible() {
 const q = query.trim().toLowerCase();
 return S.requests.filter(r => {
  if (filter === 'active' && r.state === 'resolved') return false;
  if (filter === 'new' && r.state !== 'new') return false;
  if (filter === 'resolved' && r.state !== 'resolved') return false;
  if (filter === 'mine' && (r.assignee !== S.me || r.state === 'resolved')) return false;
  return !q || [r.subject, r.user, r.host, r.message].some(x => (x || '').toLowerCase().includes(q));
 });
}
function pill(cls, text) { return h('span', {class: 'hq-pill ' + cls, text}); }
function listPanel() {
 const rows = visible();
 const box = h('section', {class: 'panel hq-list'});
 box.append(h('div', {class: 'hq-filters', role: 'tablist'}, ...FILTERS.map(([k, label]) => {
  const n = k === 'all' ? S.requests.length : S.requests.filter(r => k === 'active' ? r.state !== 'resolved' : k === 'mine' ? r.assignee === S.me && r.state !== 'resolved' : r.state === k).length;
  return h('button', {type: 'button', role: 'tab', class: 'hq-filter', 'aria-selected': String(filter === k), onclick: () => { filter = k; render(true); }}, label, h('b', {text: String(n)}));
 })));
 const search = h('input', {type: 'search', class: 'hq-search', placeholder: 'Search subject, person or device', value: query, 'aria-label': 'Search help requests'});
 search.addEventListener('input', () => { query = search.value; const l = box.querySelector('.hq-rows'); if (l) l.replaceWith(rowsList(visible())); });
 box.append(search, rowsList(rows));
 return box;
}
function rowsList(rows) {
 if (!rows.length) return h('p', {class: 'muted hq-rows', text: S.requests.length ? 'Nothing here.' : (S.settings.enabled ? 'No help requests yet.' : 'No help requests yet. Turn on the HyperX Help app in the settings below so people can send them.')});
 return h('ul', {class: 'hq-rows'}, ...rows.map(r => h('li', {},
  h('button', {type: 'button', class: 'hq-row' + (r.id === sel ? ' hq-sel' : ''), 'aria-current': r.id === sel ? 'true' : null, onclick: () => { sel = r.id; render(true); }},
   h('span', {class: 'hq-row-top'}, h('strong', {text: r.subject}), r.urgency === 'high' ? pill('hq-high', 'High') : null),
   h('span', {class: 'hq-row-sub', text: `${r.user} · ${r.host} · ${ago(r.received)}`}),
   h('span', {class: 'hq-row-sub'}, pill('hq-' + r.state, stateLabel(r.state)), r.assignee ? ' ' + r.assignee : '', r.screenshot ? ' · screenshot' : '', r.ticket ? ' · ' + r.ticket.id : '')))));
}
function detailPanel(r) {
 const box = h('section', {class: 'panel hq-detail'});
 if (!r) { box.append(h('p', {class: 'muted', text: 'Choose a request to read it and reply.'})); return box; }
 const edit = !ro(), msg = h('span', {class: 'hq-msg', role: 'status'});
 box.append(h('div', {class: 'hq-head'}, h('h2', {text: r.subject}),
  h('div', {class: 'hq-meta'}, pill('hq-' + r.state, stateLabel(r.state)), ' ', pill(r.urgency === 'high' ? 'hq-high' : 'hq-urg', urgencyLabel(r.urgency)),
   h('span', {text: ` From ${r.user} on `}), h('a', {href: '#device/' + r.host + '/agents', text: r.host}), h('span', {text: ' · sent ' + when(r.created)}))));
 const info = [];
 if (r.contact.phone) info.push(['Phone', r.contact.phone]);
 if (r.contact.email) info.push(['E-mail', r.contact.email]);
 if (r.device.os) info.push(['System', r.device.os]);
 if (r.device.ip && r.device.ip.length) info.push(['Addresses', r.device.ip.join(', ')]);
 if (r.device.session) info.push(['Session', r.device.session]);
 if (r.device.uptime !== undefined) info.push(['Up for', Math.round(r.device.uptime / 3600) + ' h']);
 info.push(['Taken by', r.assignee || 'Nobody yet']);
 if (r.ticket) info.push(['Ticket', r.ticket.url ? h('a', r.ticket.url.startsWith('#') ? {href: r.ticket.url, text: r.ticket.id} : {href: r.ticket.url, target: '_blank', rel: 'noopener noreferrer', text: r.ticket.id}) : r.ticket.id]);
 else if (r.ticket_wanted) info.push(['Ticket', 'Opening…']);
 else if (r.ticket_error) info.push(['Ticket', h('span', {class: 'hq-bad', text: r.ticket_error})]);
 box.append(h('dl', {class: 'hq-info'}, ...info.flatMap(([k, v]) => [h('dt', {text: k}), h('dd', {}, v)])));
 if (r.message) box.append(h('div', {class: 'hq-text', text: r.message}));
 if (r.screenshot) {
  const src = '/api/help/screenshot?id=' + encodeURIComponent(r.id) + '&host=' + encodeURIComponent(r.host);
  box.append(h('figure', {class: 'hq-shot'}, h('a', {href: src, target: '_blank', rel: 'noopener noreferrer', title: 'Open the screenshot at full size'},
   h('img', {src, alt: 'Screenshot sent with the request', loading: 'lazy'})),
   h('figcaption', {}, 'Screenshot the person chose to send', edit ? h('button', {type: 'button', class: 'button secondary hq-small', 'data-hx-change': true, text: 'Delete screenshot', onclick: () => act(msg, {action: 'delete_screenshot', id: r.id})}) : null)));
 }
 box.append(h('h3', {text: 'Conversation'}), h('ol', {class: 'hq-thread'}, ...r.messages.map(m => h('li', {class: 'hq-m hq-m-' + m.kind},
  h('span', {class: 'hq-m-head', text: `${m.by} · ${when(m.at)}${m.kind === 'note' ? ' · internal note' : m.kind === 'reply' ? ' · reply' : ''}`}),
  h('div', {class: 'hq-text', text: m.text})))));
 if (edit) {
  const text = h('textarea', {rows: '4', maxlength: '4000', placeholder: 'Write a reply. It appears in HyperX Help on ' + r.host + '.', 'aria-label': 'Reply'});
  text.value = draft[r.id] || ''; text.addEventListener('input', () => { draft[r.id] = text.value; });
  const next = h('select', {'aria-label': 'State after replying'}, h('option', {value: '', text: 'Keep state'}), ...S.states.map(s => h('option', {value: s.key, text: 'Then: ' + s.label})));
  const send = kind => act(msg, {action: kind, id: r.id, text: text.value, ...(kind === 'reply' && next.value ? {state: next.value} : {})}, () => { draft[r.id] = ''; });
  box.append(h('div', {class: 'hq-compose', 'data-hx-change': true}, text,
   h('div', {class: 'hq-tools'},
    h('button', {type: 'button', class: 'button', text: 'Send reply', onclick: () => send('reply')}), next,
    h('button', {type: 'button', class: 'button secondary', text: 'Add internal note', onclick: () => send('note')}))));
  const state = h('select', {'aria-label': 'State', onchange: () => act(msg, {action: 'state', id: r.id, state: state.value})}, ...S.states.map(s => h('option', {value: s.key, text: s.label, selected: s.key === r.state ? true : null})));
  state.value = r.state;
  box.append(h('div', {class: 'hq-tools', 'data-hx-change': true},
   h('label', {class: 'hq-inline'}, 'State ', state),
   r.assignee === S.me ? h('button', {type: 'button', class: 'button secondary', text: 'Release', onclick: () => act(msg, {action: 'assign', id: r.id, to: ''})})
    : h('button', {type: 'button', class: 'button secondary', text: 'Take it', onclick: () => act(msg, {action: 'assign', id: r.id, to: 'me'})}),
   !r.ticket && !r.ticket_wanted ? h('button', {type: 'button', class: 'button secondary', title: S.status && S.status.ticketing === false ? 'Opens a ticket on Workspace › Tickets (no ticketing integration is set up)' : 'Opens a ticket in the ticketing integration', text: 'Open ticket', onclick: () => act(msg, {action: 'ticket', id: r.id})}) : null,
   confirmButton('Delete request', () => act(msg, {action: 'delete', id: r.id}, () => { sel = null; })), msg));
 }
 return box;
}
function confirmButton(label, run) {
 let armed = 0;
 const b = h('button', {type: 'button', class: 'button secondary hq-danger', text: label});
 b.addEventListener('click', () => {
  if (Date.now() - armed < 4000) { armed = 0; run(); return; }
  armed = Date.now(); b.textContent = 'Click again to delete'; setTimeout(() => { if (armed) { armed = 0; b.textContent = label; } }, 4000);
 });
 return b;
}
function settingsPanel() {
 const st = S.settings, can = S.can_settings === true && !(typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true);
 const box = h('section', {class: 'panel hq-settings'});
 const head = h('div', {class: 'hq-tools'}, h('h2', {text: 'HyperX Help app'}),
  pill(st.enabled ? 'hq-resolved' : 'hq-off', st.enabled ? 'On for every device' : 'Off'),
  h('button', {type: 'button', class: 'button secondary', 'aria-expanded': String(showSettings), text: showSettings ? 'Hide settings' : 'Settings', onclick: () => { showSettings = !showSettings; render(true); }}));
 box.append(head);
 const status = S.status || {};
 box.append(h('p', {class: 'muted', text: (st.enabled ? 'People see a HyperX Help icon in the Windows notification area, or "Request IT help" in the Linux application menu, within a few minutes. ' : 'Turned off, the app is removed from devices at their next check-in. ') +
  (status.synced ? 'Last checked for new requests ' + ago(status.synced) + '.' : 'Waiting for the first check (hyperx-rmm-help.timer).')}));
 if (!showSettings) return box;
 const f = {};
 const field = (k, label, attrs) => { f[k] = h('input', {type: 'text', value: st[k], disabled: !can, ...attrs}); return h('label', {}, label, f[k]); };
 const check = (k, label) => { f[k] = h('input', {type: 'checkbox', checked: st[k], disabled: !can}); return h('label', {class: 'hq-check'}, f[k], label); };
 const num = (k, label, lo, hi) => { f[k] = h('input', {type: 'number', min: String(lo), max: String(hi), value: String(st[k]), disabled: !can}); return h('label', {}, label, f[k]); };
 const msg = h('span', {class: 'hq-msg', role: 'status'});
 box.append(h('div', {class: 'hq-form'},
  check('enabled', 'Show the HyperX Help app on every device with an agent'),
  field('company', 'Company name shown in the app', {maxlength: '60', placeholder: 'Example Ltd'}),
  field('welcome', 'Welcome text', {maxlength: '300'}),
  field('phone', 'Support phone', {maxlength: '40'}), field('email', 'Support e-mail', {maxlength: '120', placeholder: 'help@example.com'}),
  field('url', 'Support page (https)', {maxlength: '300', placeholder: 'https://help.example.com'}), field('hours', 'Support hours', {maxlength: '120', placeholder: 'Mon–Fri 08:00–18:00'}),
  check('screenshots', 'Offer "Include a screenshot" (always the person\'s choice)'),
  check('ticket', 'Open a ticket for every new request (Integrations › Ticketing, or Workspace › Tickets when none is set up)'),
  num('retention_days', 'Delete resolved requests after (days)', 7, 3650), num('screenshot_days', 'Delete screenshots after (days)', 0, 365),
  can ? h('div', {class: 'hq-tools', 'data-hx-change': true}, h('button', {type: 'button', class: 'button', text: 'Save settings', onclick: () => {
   const out = {};
   for (const [k, el] of Object.entries(f)) out[k] = el.type === 'checkbox' ? el.checked : el.type === 'number' ? parseInt(el.value, 10) : el.value;
   act(msg, {action: 'settings', settings: out});
  }}), msg) : h('p', {class: 'muted', text: 'Changing these needs the Settings permission.'})));
 return box;
}
function render(force) {
 const root = $('hq-root'), live = $('hq-live');
 if (!root) return;
 if (live) { const open = S ? S.requests.filter(r => r.state !== 'resolved').length : 0; live.textContent = !S ? (failed ? 'Unavailable' : 'Loading…') : `${open} open`; live.className = 'af-tag ' + (S ? 'af-good' : failed ? 'af-warn' : ''); }
 if (!S) { root.replaceChildren(h('div', {class: 'empty', text: failed ? 'Help requests are unavailable. Check hyperx-rmm-ops.service.' : 'Loading…'})); return; }
 const active = document.activeElement;
 if (!force && active && root.contains(active) && (active.tagName === 'TEXTAREA' || active.tagName === 'INPUT' || active.tagName === 'SELECT')) return; // never under someone typing
 if (sel && !S.requests.some(r => r.id === sel)) sel = null;
 if (!sel) { const first = visible()[0]; sel = first ? first.id : null; }
 root.replaceChildren(h('div', {class: 'hq-grid'}, listPanel(), detailPanel(S.requests.find(r => r.id === sel))), settingsPanel());
}
function onRoute() { if (location.hash === '#help') { render(true); load(); } }
function init() {
 window.addEventListener('hashchange', onRoute);
 window.addEventListener('hx-role', () => { if (location.hash === '#help') render(true); });
 let tick = 0;   // every 20 s on the page; every 80 s elsewhere, for the New badge in the menu
 setInterval(() => { tick++; if (!document.hidden && (location.hash === '#help' || tick % 4 === 0)) load(); }, 20000);
 onRoute(); if (location.hash !== '#help') load();
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
