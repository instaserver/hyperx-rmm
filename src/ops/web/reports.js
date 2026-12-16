/* HX REPORTS 1.0: Administration › Reports (#reports).
 * Download a PDF or CSV report now, and weekly or monthly schedules that e-mail them (src/common/hxreports.py).
 * Data: GET /api/reports, downloads: GET /api/reports/download, changes: POST /api/reports.
 * Read-only users see the schedules and can download reports; they get no change controls (the server refuses their
 * changes anyway). Change controls carry data-hx-change so the shared Read-only view hides them too. */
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
let S = null, failed = false, loading = null, editing = null, dl = null, dlKey = '';
const ro = () => !S || S.read_only === true || (typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true);
const when = ts => ts ? new Date(ts * 1000).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'}) : '';
const kindTitle = k => ((S && S.kinds.find(x => x.key === k)) || {}).title || k;
const groupName = id => ((S && S.groups.find(g => g.id === id)) || {}).name;
function cadence(s) {
 const day = s.frequency === 'weekly' ? 'every ' + S.weekdays[s.weekday] : 'monthly on day ' + s.monthday;
 return `${day[0].toUpperCase() + day.slice(1)} at ${s.at}`;
}

async function load() {
 if (loading) return loading;
 loading = (async () => {
  try {
   const r = await fetch('/api/reports', {cache: 'no-store', credentials: 'same-origin'});
   if (!r.ok) throw Error();
   S = await r.json(); failed = false;
  } catch (e) { failed = true; }
  finally { loading = null; }
  render();
 })();
 return loading;
}
async function post(body) {
 const r = await fetch('/api/reports', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json', 'X-HX-Reports': '1'}, body: JSON.stringify(body)});
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (!r.ok) throw Error(j.error || (r.status === 403 ? 'Read-only access: ask a HyperX RMM administrator to make this change' : 'The change was not saved (HTTP ' + r.status + ')'));
 return j;
}
async function act(msg, body, done) {
 msg.textContent = 'Saving…'; msg.className = 'rp-msg';
 try { const j = await post(body); if (done) done(j); await load(); }
 catch (e) { msg.textContent = e.message; msg.className = 'rp-msg rp-err'; }
}
function confirmButton(label, run) {
 let armed = 0;
 const b = h('button', {type: 'button', class: 'button secondary rp-danger', 'data-hx-change': true, text: label, onclick: () => {
  if (armed) { clearTimeout(armed); armed = 0; run(); return; }
  b.textContent = 'Click again to confirm'; armed = setTimeout(() => { armed = 0; b.textContent = label; }, 4000);
 }});
 return b;
}
const groupSelect = (value, id) => h('select', {id, 'aria-label': 'Devices'},
 h('option', {value: '', text: 'All devices'}),
 ...(S.clients || []).map(c => { const o = h('option', {value: 'client:' + c.id, text: `Client: ${c.name} (${c.count})`}); if (value === 'client:' + c.id) o.selected = true; return o; }),   // HX CLIENTS 1.0
 ...(S.groups || []).map(g => { const o = h('option', {value: String(g.id), text: `${g.name} (${g.count})`}); if (value === g.id) o.selected = true; return o; }));
const kindBoxes = (chosen, name) => h('div', {class: 'rp-kinds'}, ...S.kinds.map(k =>
 h('label', {class: 'rp-check'}, h('input', {type: 'checkbox', name, value: k.key, checked: chosen.includes(k.key)}), ' ' + k.title)));
const picked = (root, name) => [...root.querySelectorAll(`input[name="${name}"]:checked`)].map(x => x.value);

// ------------------------------------------------------------ download now (everyone)
function downloadPanel() {
 const box = h('section', {class: 'panel rp-panel'});
 const kinds = kindBoxes(S.kinds.map(k => k.key), 'rp-now-kind');
 const group = groupSelect(null, 'rp-now-group');
 const range = h('select', {'aria-label': 'Period'}, h('option', {value: 'weekly', text: 'Last 7 days'}), h('option', {value: 'monthly', text: 'Last 30 days'}));
 const msg = h('span', {class: 'rp-msg', role: 'status'});
 const get = fmt => {
  const k = picked(box, 'rp-now-kind');
  if (!k.length) { msg.textContent = 'Choose at least one report.'; msg.className = 'rp-msg rp-err'; return; }
  msg.textContent = fmt === 'pdf' ? 'Building the PDF…' : 'Building the CSV…'; msg.className = 'rp-msg';
  const a = h('a', {href: '/api/reports/download?' + new URLSearchParams({kinds: k.join(','), format: fmt, group: group.value, frequency: range.value}), download: ''});
  document.body.append(a); a.click(); a.remove();
  setTimeout(() => { if (msg.textContent.startsWith('Building')) msg.textContent = ''; }, 4000);
 };
 box.append(h('h2', {text: 'Download a report now'}),
  h('p', {class: 'muted', text: 'Built from the current data. The CSV has every row; with more than one report it comes as a ZIP with one CSV per report.'}),
  kinds,
  h('div', {class: 'rp-row'}, h('label', {}, 'Devices ', group), h('label', {}, 'Period ', range),
   h('button', {type: 'button', class: 'button', text: 'Download PDF', onclick: () => get('pdf')}),
   h('button', {type: 'button', class: 'button secondary', text: 'Download CSV', onclick: () => get('csv')}), msg));
 return box;
}

// ------------------------------------------------------------ schedules
function editor(s) {
 const isNew = !s.id;
 const form = h('form', {class: 'panel rp-panel rp-editor', 'data-hx-change': true});
 const name = h('input', {type: 'text', maxlength: 80, value: s.name || '', placeholder: 'For example Weekly patch report', required: true, 'aria-label': 'Schedule name'});
 const freq = h('select', {'aria-label': 'How often'}, h('option', {value: 'weekly', text: 'Weekly'}), h('option', {value: 'monthly', text: 'Monthly'}));
 freq.value = s.frequency || 'weekly';
 const weekday = h('select', {'aria-label': 'Day of the week'}, ...S.weekdays.map((d, i) => h('option', {value: String(i), text: d})));
 weekday.value = String(s.weekday ?? 0);
 const monthday = h('select', {'aria-label': 'Day of the month'}, ...Array.from({length: 28}, (_, i) => h('option', {value: String(i + 1), text: 'Day ' + (i + 1)})));
 monthday.value = String(s.monthday || 1);
 const at = h('input', {type: 'time', value: s.at || '07:00', required: true, 'aria-label': 'Time'});
 const sync = () => { weekday.hidden = freq.value !== 'weekly'; monthday.hidden = freq.value !== 'monthly'; };
 freq.addEventListener('change', sync); sync();
 const pdf = h('input', {type: 'checkbox', checked: !s.formats || s.formats.includes('pdf')});
 const csv = h('input', {type: 'checkbox', checked: !!(s.formats && s.formats.includes('csv'))});
 const to = h('textarea', {rows: 2, spellcheck: 'false', placeholder: 'ops@example.com, manager@example.com', 'aria-label': 'Recipients'});
 to.value = (s.recipients || []).join(', ');
 const on = h('input', {type: 'checkbox', checked: s.enabled !== false});
 const msg = h('span', {class: 'rp-msg', role: 'status'});
 form.append(
  h('h2', {text: isNew ? 'New report schedule' : 'Change “' + s.name + '”'}),
  h('div', {class: 'rp-grid'},
   h('label', {}, h('span', {text: 'Name'}), name),
   h('label', {}, h('span', {text: 'Devices'}), groupSelect(s.client_id ? 'client:' + s.client_id : s.group_id ?? null, 'rp-ed-group')),
   h('div', {class: 'rp-field'}, h('span', {text: 'When'}), h('div', {class: 'rp-row'}, freq, weekday, monthday, at)),
   h('div', {class: 'rp-field'}, h('span', {text: 'Format'}), h('div', {class: 'rp-row'}, h('label', {class: 'rp-check'}, pdf, ' PDF'), h('label', {class: 'rp-check'}, csv, ' CSV')))),
  h('div', {class: 'rp-field'}, h('span', {text: 'Reports'}), kindBoxes(s.kinds || ['patch'], 'rp-ed-kind')),
  h('label', {class: 'rp-field'}, h('span', {text: 'Recipients'}), to,
   h('small', {class: 'muted', text: 'Up to 20 addresses. Leave empty to use the recipients of the E-mail channel (Administration › Notifications), which also sends these reports.'})),
  h('label', {class: 'rp-check'}, on, ' Send on schedule'),
  h('div', {class: 'rp-row'},
   h('button', {type: 'submit', class: 'button', text: isNew ? 'Add schedule' : 'Save schedule'}),
   h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: () => { editing = null; render(true); }}), msg));
 form.addEventListener('submit', e => {
  e.preventDefault();
  const formats = [pdf.checked && 'pdf', csv.checked && 'csv'].filter(Boolean);
  const g = form.querySelector('#rp-ed-group').value;
  act(msg, {action: 'save', id: s.id ?? null, schedule: {name: name.value, kinds: picked(form, 'rp-ed-kind'), formats, frequency: freq.value,
   weekday: +weekday.value, monthday: +monthday.value, at: at.value, group: g ? (g.startsWith('client:') ? g : +g) : null, recipients: to.value, enabled: on.checked}},
   () => { editing = null; });
 });
 return form;
}

function lastResult(s) {
 if (s.send_now) return h('span', {class: 'rp-pill', text: 'Sending within a minute'});
 if (!s.last_run) return h('span', {class: 'muted', text: 'Not sent yet'});
 return h('span', {class: 'rp-pill ' + (s.last_ok ? 'rp-good' : 'rp-bad'), title: s.last_message || '', text: (s.last_ok ? 'Sent ' : 'Failed ') + when(s.last_run)});
}
function schedulesPanel(admin) {
 const box = h('section', {class: 'panel rp-panel'});
 const head = h('div', {class: 'rp-head'}, h('h2', {text: 'Schedules'}),
  admin ? h('button', {type: 'button', class: 'button', 'data-hx-change': true, text: 'New schedule', onclick: () => { editing = 'new'; render(true); }}) : null);
 box.append(head);
 if (!S.schedules.length) {
  box.append(h('p', {class: 'muted', text: admin ? 'No schedules yet. Add one to e-mail reports every week or month.' : 'No schedules yet.'}));
  return box;
 }
 const rows = S.schedules.map(s => {
  const msg = h('span', {class: 'rp-msg', role: 'status'});
  return h('tr', {class: s.enabled ? '' : 'rp-off'},
   h('td', {}, h('strong', {text: s.name}), s.enabled ? null : h('span', {class: 'rp-pill', text: 'Paused'}),
    h('div', {class: 'rp-sub', text: (s.client_id ? 'Client: ' + (s.group_name || '#' + s.client_id) : s.group_id ? (groupName(s.group_id) || s.group_name || 'Deleted group') : 'All devices') + ' · ' + s.formats.map(f => f.toUpperCase()).join(' + ')})),
   h('td', {text: s.kinds.map(kindTitle).join(', ')}),
   h('td', {}, cadence(s), h('div', {class: 'rp-sub', text: s.enabled ? 'Next: ' + (s.next_run ? when(s.next_run) : 'worked out within a minute') : 'Paused'})),
   h('td', {class: 'rp-to', text: s.recipients.length ? s.recipients.join(', ') : 'E-mail channel recipients'}),
   h('td', {}, lastResult(s), s.last_ok === false && s.last_message ? h('div', {class: 'rp-err', text: s.last_message}) : null),
   admin ? h('td', {class: 'rp-actions', 'data-hx-change': true},
    h('button', {type: 'button', class: 'button secondary', text: 'Change', onclick: () => { editing = s.id; render(true); $('rp-root').scrollIntoView({behavior: 'smooth'}); }}),
    h('button', {type: 'button', class: 'button secondary', text: s.enabled ? 'Pause' : 'Resume', onclick: () => act(msg, {action: 'enable', id: s.id, enabled: !s.enabled})}),
    h('button', {type: 'button', class: 'button secondary', text: 'Send now', disabled: s.send_now, onclick: () => act(msg, {action: 'send_now', id: s.id})}),
    confirmButton('Delete', () => act(msg, {action: 'delete', id: s.id})), msg) : null);
 });
 box.append(h('div', {class: 'tablewrap'}, h('table', {class: 'rp-table'},
  h('thead', {}, h('tr', {}, ...['Name', 'Reports', 'When', 'Recipients', 'Last send', admin ? '' : null].filter(x => x !== null).map(t => h('th', {text: t})))),
  h('tbody', {}, ...rows))));
 return box;
}
function runsPanel() {
 const box = h('section', {class: 'panel rp-panel'}, h('h2', {text: 'Recent sends'}));
 if (!S.runs.length) { box.append(h('p', {class: 'muted', text: 'Nothing sent yet.'})); return box; }
 box.append(h('div', {class: 'tablewrap'}, h('table', {class: 'rp-table'},
  h('thead', {}, h('tr', {}, ...['Time', 'Schedule', 'Period', 'How', 'Result'].map(t => h('th', {text: t})))),
  h('tbody', {}, ...S.runs.map(r => h('tr', {}, h('td', {text: when(r.ts)}), h('td', {text: r.name}), h('td', {text: r.period || ''}),
   h('td', {text: r.trigger || ''}), h('td', {}, h('span', {class: 'rp-pill ' + (r.ok ? 'rp-good' : 'rp-bad'), text: r.ok ? 'Sent' : 'Failed'}), ' ', r.message || '')))))));
 return box;
}
function changesPanel() {
 if (!S.changes.length) return null;
 return h('section', {class: 'panel rp-panel'}, h('h2', {text: 'Changes'}),
  h('ul', {class: 'rp-changes'}, ...S.changes.map(c => h('li', {}, h('span', {class: 'muted', text: when(c.ts) + ' · ' + c.actor + ' · '}), c.summary))));
}

function render(force) {
 const root = $('rp-root'), live = $('rp-live');
 if (!root) return;
 if (live) { live.textContent = !S ? (failed ? 'Unavailable' : 'Loading…') : ro() ? 'Read-only view' : `${S.schedules.length} schedule${S.schedules.length === 1 ? '' : 's'}`; live.className = 'af-tag ' + (S ? 'af-good' : failed ? 'af-warn' : ''); }
 if (!S) { root.replaceChildren(h('div', {class: 'empty', text: failed ? 'Reports are unavailable. Check hyperx-rmm-ops.service.' : 'Loading…'})); return; }
 if (!force && editing !== null && root.querySelector('.rp-editor')) return; // a background refresh leaves an open editor alone
 const admin = !ro();
 const ed = admin && editing !== null ? editor(editing === 'new' ? {} : S.schedules.find(s => s.id === editing) || {}) : null;
 const key = JSON.stringify(S.groups);
 if (!dl || key !== dlKey) { dl = downloadPanel(); dlKey = key; } // keeps the choices made in it across refreshes
 root.replaceChildren(...[ed, schedulesPanel(admin), dl, runsPanel(), changesPanel()].filter(Boolean));
}
function onRoute() { if (location.hash === '#reports') { render(true); load(); } }
function init() {
 window.addEventListener('hashchange', onRoute);
 window.addEventListener('hx-role', () => { if (location.hash === '#reports') render(true); });
 setInterval(() => { if (!document.hidden && location.hash === '#reports') load(); }, 30000);
 onRoute();
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
