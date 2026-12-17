/* HX ASSET LIFECYCLE 1.0: Protection › Asset lifecycle (#lifecycle) and the device page's Lifecycle tab.
 * Warranties, software licenses, hardware age and a refresh plan (src/common/hxlifecycle.py).
 * Data: GET /api/lifecycle (the page), GET /api/lifecycle/device?host= (the tab); changes: POST /api/lifecycle.
 * Everything is shown as text, never as HTML. Read-only users see everything and get no change controls
 * (data-hx-change; the server refuses their changes anyway). */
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
const STATUS = {expired: 'Expired', expiring: 'Ending soon', active: 'Active', perpetual: 'Perpetual', unknown: 'Not recorded',
 overdue: 'Past its lifespan', due: 'Due for refresh', ok: 'Within lifespan'};
const LEVEL = {expired: 'critical', expiring: 'warning', active: 'healthy', perpetual: 'healthy', unknown: 'unknown', overdue: 'critical', due: 'warning', ok: 'healthy'};
const RANK = {expired: 0, overdue: 0, expiring: 1, due: 1, unknown: 2, active: 3, ok: 3, perpetual: 4};
const fmtDay = d => d ? new Date(d + 'T12:00:00').toLocaleDateString([], {year: 'numeric', month: 'short', day: 'numeric'}) : '—';
const money = (v, cur) => v === null || v === undefined ? '' : (cur ? cur + ' ' : '') + Number(v).toLocaleString([], {minimumFractionDigits: 0, maximumFractionDigits: 2});
const left = n => n === null || n === undefined ? '' : n < 0 ? Math.abs(n) + ' days ago' : n === 0 ? 'today' : 'in ' + n + ' days';
const roPage = () => !L || L.read_only === true || (typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true);
const pill = (status, text) => h('span', {class: 'lc-pill lc-' + (LEVEL[status] || 'unknown'), text: text || STATUS[status] || status});

async function post(body) {
 const r = await fetch('/api/lifecycle', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json', 'X-HX-Lifecycle': '1'}, body: JSON.stringify(body)});
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (!r.ok) throw Error(j.error || (r.status === 403 ? 'Read-only access: ask a HyperX RMM administrator to make this change' : 'The change was not saved (HTTP ' + r.status + ')'));
 return j;
}
async function act(msg, body, done) {
 msg.textContent = 'Saving…'; msg.className = 'lc-msg';
 try { await post(body); msg.textContent = 'Saved.'; if (done) await done(); }
 catch (e) { msg.textContent = e.message; msg.className = 'lc-msg lc-bad'; }
}
function confirmButton(label, run) {
 let armed = 0;
 const b = h('button', {type: 'button', class: 'button secondary lc-danger', 'data-hx-change': true, text: label, onclick: () => {
  if (Date.now() - armed < 4000) { armed = 0; run(); return; }
  armed = Date.now(); b.textContent = 'Click again to confirm';
  setTimeout(() => { if (armed) { armed = 0; b.textContent = label; } }, 4000);
 }});
 return b;
}

// ------------------------------------------------------------ the device record form (page and device tab)
function assetForm(r, settings, onDone, onCancel) {
 const msg = h('span', {class: 'lc-msg', role: 'status'});
 const f = {
  class: h('select', {}, h('option', {value: 'auto', text: 'Automatic (' + (r.class_set ? 'from the operating system' : r.class) + ')'}),
   h('option', {value: 'workstation', text: 'Workstation'}), h('option', {value: 'server', text: 'Server'})),
  purchased: h('input', {type: 'date', value: r.purchased || ''}),
  warranty_end: h('input', {type: 'date', value: r.warranty_end || ''}),
  coverage: h('input', {type: 'text', maxlength: 120, placeholder: 'Next business day on-site', value: r.coverage || ''}),
  supplier: h('input', {type: 'text', maxlength: 120, value: r.supplier || ''}),
  order_ref: h('input', {type: 'text', maxlength: 80, value: r.order_ref || ''}),
  cost: h('input', {type: 'number', min: 0, step: '0.01', placeholder: settings['cost_' + r.class] == null ? '' : 'Default ' + settings['cost_' + r.class], value: r.cost_set ? r.cost : ''}),
  lifespan: h('input', {type: 'number', min: 1, max: 15, step: 1, placeholder: 'Default ' + settings['lifespan_' + r.class], value: r.lifespan_set ? r.lifespan : ''}),
  notes: h('textarea', {rows: 3, maxlength: 2000, value: r.notes || ''}),
 };
 f.class.value = r.class_set ? r.class : 'auto';
 const field = (label, el, hint) => h('label', {}, h('span', {text: label}), el, hint ? h('small', {text: hint}) : null);
 const save = h('button', {type: 'submit', class: 'button', text: 'Save'});
 const form = h('form', {class: 'lc-form', 'data-hx-change': true, onsubmit: e => {
  e.preventDefault();
  act(msg, {action: 'asset_save', host: r.name, class: f.class.value, purchased: f.purchased.value, warranty_end: f.warranty_end.value,
   coverage: f.coverage.value, supplier: f.supplier.value, order_ref: f.order_ref.value, cost: f.cost.value === '' ? null : Number(f.cost.value),
   lifespan: f.lifespan.value === '' ? null : Number(f.lifespan.value), notes: f.notes.value}, onDone);
 }},
  h('div', {class: 'lc-grid'},
   field('Purchase date', f.purchased, r.firmware_date && !r.purchased ? 'Without one, age is estimated from the firmware date ' + fmtDay(r.firmware_date) + '.' : null),
   field('Warranty ends', f.warranty_end), field('Coverage', f.coverage), field('Supplier', f.supplier), field('Order or invoice', f.order_ref),
   field('Device class', f.class), field('Lifespan (years)', f.lifespan), field('Replacement cost' + (settings.currency ? ' (' + settings.currency + ')' : ''), f.cost)),
  field('Notes', f.notes, 'Do not put license keys or passwords here; keep them in the secrets vault.'),
  h('div', {class: 'lc-actions'}, save, onCancel ? h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: onCancel}) : null,
   r.recorded ? confirmButton('Clear record', () => act(msg, {action: 'asset_forget', host: r.name}, onDone)) : null, msg));
 return form;
}
function facts(r, settings) {
 const est = r.since_source === 'firmware';
 const dl = h('dl', {class: 'lc-facts'});
 const add = (k, ...v) => dl.append(h('dt', {text: k}), h('dd', {}, ...v));
 add('Hardware', [r.vendor, r.model].filter(Boolean).join(' ') || '—', r.serial ? h('small', {text: 'Serial ' + r.serial}) : null);
 add('Class', r.class === 'server' ? 'Server' : 'Workstation', r.class_set ? null : h('small', {text: 'automatic'}));
 add('In service since', r.since ? fmtDay(r.since) : 'Unknown', est ? h('small', {text: 'estimated from the firmware date'}) : null);
 add('Age', r.age_years === null ? 'Unknown' : (est ? 'at least ' : '') + r.age_years.toFixed(1) + ' years');
 add('Replace by', r.replace_by ? fmtDay(r.replace_by) : '—', pill(r.refresh), h('small', {text: r.lifespan + '-year lifespan' + (r.lifespan_set ? '' : ' (default)')}));
 add('Warranty', r.warranty_end ? fmtDay(r.warranty_end) : 'Not recorded', r.warranty_end ? pill(r.warranty) : null, r.warranty_days !== null ? h('small', {text: left(r.warranty_days)}) : null);
 if (r.coverage) add('Coverage', r.coverage);
 if (r.supplier || r.order_ref) add('Supplier', [r.supplier, r.order_ref].filter(Boolean).join(' · '));
 add('Replacement cost', r.cost === null ? '—' : money(r.cost, settings.currency), r.cost !== null && !r.cost_set ? h('small', {text: 'default'}) : null);
 if (r.notes) add('Notes', h('span', {class: 'lc-notes', text: r.notes}));
 if (r.updated) add('Last changed', new Date(r.updated * 1000).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'}) + ' by ' + r.updated_by);
 return dl;
}

// ------------------------------------------------------------ the Asset lifecycle page
let L = null, failed = false, loading = null, view = 'devices', editing = null, q = '', show = 'all';
async function load() {
 if (loading) return loading;
 loading = (async () => {
  try {
   const r = await fetch('/api/lifecycle', {cache: 'no-store', credentials: 'same-origin'});
   if (!r.ok) throw Error();
   L = await r.json(); failed = false;
  } catch (e) { failed = true; }
  finally { loading = null; }
  if (location.hash === '#lifecycle') render();
 })();
 return loading;
}
function kpi(label, value, detail, level, go) {
 const c = h('article', {class: 'card kpi lc-kpi', 'data-level': level || 'unknown', tabindex: go ? 0 : null, role: go ? 'button' : null},
  h('div', {class: 'label', text: label}), h('div', {class: 'value', text: value}), h('div', {class: 'detail', text: detail}));
 if (go) { c.addEventListener('click', go); c.addEventListener('keydown', e => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); go(); } }); }
 return c;
}
function kpis() {
 const s = L.summary, cfg = L.settings, w = L.plan.window;
 const goto = (v, f) => () => { view = v; show = f; editing = null; render(); };
 return h('div', {class: 'kpis lc-kpis'},
  kpi('Warranties expired', String(s.warranty_expired), s.warranty_expiring + ' ending within ' + cfg.warn_days + ' days', s.warranty_expired ? 'critical' : s.warranty_expiring ? 'warning' : 'healthy', goto('devices', 'warranty')),
  kpi('No warranty recorded', String(s.warranty_unknown), s.recorded + ' of ' + s.devices + ' devices have a record', s.warranty_unknown ? 'warning' : 'healthy', goto('devices', 'norecord')),
  kpi('Past their lifespan', String(s.refresh_overdue), s.refresh_due + ' more due within ' + cfg.plan_months + ' months', s.refresh_overdue ? 'critical' : s.refresh_due ? 'warning' : 'healthy', goto('devices', 'refresh')),
  kpi('Average age', s.average_age === null ? '—' : s.average_age.toFixed(1) + ' y', s.age_unknown + ' unknown · ' + s.age_estimated + ' estimated', s.age_unknown ? 'warning' : 'healthy', goto('devices', 'age')),
  kpi('Licenses ending', String(s.licenses_expired + s.licenses_expiring), s.licenses_expired + ' expired · ' + s.licenses + ' recorded', s.licenses_expired ? 'critical' : s.licenses_expiring ? 'warning' : 'healthy', goto('licenses', 'all')),
  kpi('Refresh budget', w.devices ? money(w.cost, cfg.currency) || '—' : '—', w.devices + ' device' + (w.devices === 1 ? '' : 's') + ' by ' + fmtDay(w.until) + (w.unpriced ? ' · ' + w.unpriced + ' without a cost' : ''), w.devices ? 'warning' : 'healthy', goto('plan', 'all')));
}
const FILTERS = {all: 'All devices', warranty: 'Warranty expired or ending', norecord: 'No warranty recorded', refresh: 'Past lifespan or due', age: 'Age unknown'};
function deviceMatches(r) {
 if (q && ![r.name, r.vendor, r.model, r.serial, r.supplier, r.os].some(x => (x || '').toLowerCase().includes(q))) return false;
 if (show === 'warranty') return ['expired', 'expiring'].includes(r.warranty);
 if (show === 'norecord') return r.warranty === 'unknown';
 if (show === 'refresh') return ['overdue', 'due'].includes(r.refresh);
 if (show === 'age') return r.refresh === 'unknown';
 return true;
}
function openDevice(name) {
 return e => {
  e.preventDefault();
  location.hash = '#device/' + encodeURIComponent(name) + '/agents';
  setTimeout(() => { const b = document.querySelector('#device [data-hd-tab="lifecycle"]'); if (b) b.click(); }, 60);
 };
}
function devicesView() {
 const admin = !roPage(), cfg = L.settings;
 const search = h('input', {type: 'search', placeholder: 'Filter by device, model, serial or supplier…', 'aria-label': 'Filter devices', value: q,
  oninput: e => { q = e.target.value.trim().toLowerCase(); draw(); }});
 const sel = h('select', {'aria-label': 'Which devices', onchange: e => { show = e.target.value; draw(); }}, ...Object.entries(FILTERS).map(([k, v]) => h('option', {value: k, text: v})));
 sel.value = show;
 const csvBtn = h('button', {type: 'button', class: 'button secondary', text: 'Export CSV', onclick: () => csv()});
 const wrap = h('div', {class: 'tablewrap'});
 function draw() {
  const rows = L.devices.filter(deviceMatches).sort((a, b) => Math.min(RANK[a.warranty], RANK[a.refresh]) - Math.min(RANK[b.warranty], RANK[b.refresh]) || a.name.localeCompare(b.name));
  const tb = h('tbody');
  for (const r of rows) {
   const est = r.since_source === 'firmware';
   const tr = h('tr', {'data-level': LEVEL[RANK[r.warranty] <= RANK[r.refresh] ? r.warranty : r.refresh]},
    h('td', {class: 'lc-dev'}, h('a', {href: '#device/' + encodeURIComponent(r.name) + '/agents', text: r.name, onclick: openDevice(r.name)}),
     h('small', {text: r.enrolled ? [r.vendor, r.model].filter(Boolean).join(' ') || r.os || '' : 'No longer reporting'})),
    h('td', {text: r.class === 'server' ? 'Server' : 'Workstation'}),
    h('td', {}, r.since ? fmtDay(r.since) : '—', est ? h('small', {text: 'firmware date'}) : null),
    h('td', {text: r.age_years === null ? '—' : (est ? '≥ ' : '') + r.age_years.toFixed(1) + ' y'}),
    h('td', {}, r.replace_by ? fmtDay(r.replace_by) : '—', h('div', {}, pill(r.refresh))),
    h('td', {}, r.warranty_end ? fmtDay(r.warranty_end) : '—', h('div', {}, pill(r.warranty)), r.warranty_days !== null ? h('small', {text: left(r.warranty_days)}) : null),
    h('td', {text: r.cost === null ? '—' : money(r.cost, cfg.currency)}),
    h('td', {}, admin ? h('button', {type: 'button', class: 'button secondary lc-small', 'data-hx-change': true, text: editing === r.name ? 'Close' : 'Edit',
     onclick: () => { editing = editing === r.name ? null : r.name; draw(); }}) : null));
   tb.append(tr);
   if (admin && editing === r.name) {
    const td = h('td', {colspan: 8}, assetForm(r, cfg, async () => { editing = null; await load(); }, () => { editing = null; draw(); }));
    tb.append(h('tr', {class: 'lc-edit'}, td));
   }
  }
  if (!rows.length) tb.append(h('tr', {}, h('td', {colspan: 8, class: 'muted', text: L.devices.length ? 'No device matches this filter.' : 'No devices yet. Devices appear here once their agents send an inventory.'})));
  wrap.replaceChildren(h('table', {class: 'lc-table'}, h('thead', {}, h('tr', {}, ...['Device', 'Class', 'In service since', 'Age', 'Replace by', 'Warranty', 'Cost', ''].map(t => h('th', {text: t})))), tb));
 }
 draw();
 return [h('div', {class: 'lc-controls'}, search, sel, csvBtn), wrap,
  h('p', {class: 'muted lc-note', text: 'Age counts from the purchase date. Without one, it is estimated from the firmware release date the agent reports; a firmware update moves that date forward, so an estimated age is a lower bound (≥). Set purchase and warranty dates with Edit, or on the device page.'})];
}
function csv() {
 const esc = v => { let s = String(v ?? ''); if (/^[=+\-@\t\r]/.test(s)) s = "'" + s; return /[",\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
 const out = [['Device', 'Class', 'Vendor', 'Model', 'Serial', 'In service since', 'Source', 'Age (years)', 'Lifespan', 'Replace by', 'Refresh', 'Warranty ends', 'Warranty', 'Coverage', 'Supplier', 'Order', 'Cost', 'Currency']];
 for (const r of L.devices.filter(deviceMatches)) out.push([r.name, r.class, r.vendor, r.model, r.serial, r.since || '', r.since_source || '', r.age_years ?? '', r.lifespan, r.replace_by || '', r.refresh, r.warranty_end || '', r.warranty, r.coverage, r.supplier, r.order_ref, r.cost ?? '', L.settings.currency]);
 const a = h('a', {download: 'asset-lifecycle.csv'});
 a.href = URL.createObjectURL(new Blob(['\ufeff' + out.map(r => r.map(esc).join(',')).join('\r\n') + '\r\n'], {type: 'text/csv'}));
 document.body.append(a); a.click(); setTimeout(() => { URL.revokeObjectURL(a.href); a.remove(); }, 1000);
}

function licenseForm(l, onDone, onCancel) {
 const msg = h('span', {class: 'lc-msg', role: 'status'});
 const f = {
  name: h('input', {type: 'text', maxlength: 120, required: true, placeholder: 'Microsoft 365 Business Premium', value: l.name || ''}),
  vendor: h('input', {type: 'text', maxlength: 120, value: l.vendor || ''}),
  kind: h('select', {}, ...L.license_kinds.map(k => h('option', {value: k.key, text: k.title}))),
  seats: h('input', {type: 'number', min: 1, step: 1, value: l.seats ?? ''}),
  expires: h('input', {type: 'date', value: l.expires || ''}),
  cost: h('input', {type: 'number', min: 0, step: '0.01', value: l.cost ?? ''}),
  auto_renew: h('input', {type: 'checkbox', checked: l.auto_renew}),
  match: h('input', {type: 'text', maxlength: 80, placeholder: 'Acrobat', value: l.match || ''}),
  devices: h('textarea', {rows: 2, placeholder: 'FS01, WS-0142', value: (l.devices || []).join(', ')}),
  notes: h('textarea', {rows: 2, maxlength: 2000, value: l.notes || ''}),
 };
 f.kind.value = l.kind || 'subscription';
 const field = (label, el, hint) => h('label', {}, h('span', {text: label}), el, hint ? h('small', {text: hint}) : null);
 return h('form', {class: 'lc-form', 'data-hx-change': true, onsubmit: e => {
  e.preventDefault();
  act(msg, {action: 'license_save', id: l.id ?? null, name: f.name.value, vendor: f.vendor.value, kind: f.kind.value,
   seats: f.seats.value === '' ? null : Number(f.seats.value), expires: f.expires.value, cost: f.cost.value === '' ? null : Number(f.cost.value),
   auto_renew: f.auto_renew.checked, match: f.match.value, devices: f.devices.value, notes: f.notes.value}, onDone);
 }},
  h('h3', {text: l.id ? 'Edit license' : 'New license'}),
  h('div', {class: 'lc-grid'}, field('Name', f.name), field('Vendor', f.vendor), field('Kind', f.kind), field('Seats', f.seats),
   field('Expires or renews', f.expires, 'Leave empty only for a perpetual license.'), field('Renewal cost' + (L.settings.currency ? ' (' + L.settings.currency + ')' : ''), f.cost),
   field('Count installs of', f.match, 'Part of a program or package name in the software inventory.'),
   h('label', {class: 'lc-check'}, f.auto_renew, h('span', {text: 'Renews automatically'}))),
  field('Assigned devices', f.devices, 'Device names, separated by commas. Used for seats when no software name is given, and to include the license in group or client reports.'),
  field('Notes', f.notes, 'Do not store license keys here; keep them in the secrets vault.'),
  h('div', {class: 'lc-actions'}, h('button', {type: 'submit', class: 'button', text: 'Save'}), h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: onCancel}),
   l.id ? confirmButton('Delete license', () => act(msg, {action: 'license_delete', id: l.id}, onDone)) : null, msg));
}
function licensesView() {
 const admin = !roPage(), cfg = L.settings;
 const out = [];
 if (admin) out.push(h('div', {class: 'lc-controls', 'data-hx-change': true}, h('button', {type: 'button', class: 'button', text: 'Add license', onclick: () => { editing = 'license:new'; render(); }})));
 if (admin && editing === 'license:new') out.push(licenseForm({}, async () => { editing = null; await load(); }, () => { editing = null; render(); }));
 const rows = [...L.licenses].sort((a, b) => RANK[a.status] - RANK[b.status] || (a.expires || '9999').localeCompare(b.expires || '9999') || a.name.localeCompare(b.name));
 const tb = h('tbody');
 for (const l of rows) {
  const used = l.in_use === null ? '—' : String(l.in_use) + (l.installed !== null ? ' installed' : ' assigned');
  tb.append(h('tr', {'data-level': LEVEL[l.status]},
   h('td', {class: 'lc-dev'}, h('strong', {text: l.name}), h('small', {text: [l.vendor, L.license_kinds.find(k => k.key === l.kind)?.title].filter(Boolean).join(' · ')})),
   h('td', {}, l.seats ? String(l.seats) : '—'),
   h('td', {}, used, l.over ? h('div', {}, pill('expired', 'Over-allocated')) : null),
   h('td', {}, l.expires ? fmtDay(l.expires) : '—', l.days_left !== null ? h('small', {text: left(l.days_left)}) : null),
   h('td', {}, pill(l.status), l.auto_renew && l.status !== 'perpetual' ? h('small', {text: 'renews automatically'}) : null),
   h('td', {text: l.cost === null ? '—' : money(l.cost, cfg.currency)}),
   h('td', {}, admin ? h('button', {type: 'button', class: 'button secondary lc-small', 'data-hx-change': true, text: editing === 'license:' + l.id ? 'Close' : 'Edit',
    onclick: () => { editing = editing === 'license:' + l.id ? null : 'license:' + l.id; render(); }}) : null)));
  if (admin && editing === 'license:' + l.id) tb.append(h('tr', {class: 'lc-edit'}, h('td', {colspan: 7}, licenseForm(l, async () => { editing = null; await load(); }, () => { editing = null; render(); }))));
 }
 if (!rows.length) tb.append(h('tr', {}, h('td', {colspan: 7, class: 'muted', text: 'No licenses yet. Add subscriptions, perpetual licenses and support contracts to be warned before they end.'})));
 out.push(h('div', {class: 'tablewrap'}, h('table', {class: 'lc-table'}, h('thead', {}, h('tr', {}, ...['License', 'Seats', 'In use', 'Expires', 'Status', 'Renewal cost', ''].map(t => h('th', {text: t})))), tb)));
 if (!L.inventory_readable && L.licenses.some(l => l.match)) out.push(h('p', {class: 'muted lc-note', text: 'Installs cannot be counted until the software inventory has data.'}));
 return out;
}
function bar(share, over) {
 const e = h('span', {class: 'lc-bar' + (over ? ' lc-bar-over' : '')});
 e.style.width = Math.round(100 * share) + '%';   // CSSOM, allowed by the console's Content Security Policy
 return h('span', {class: 'lc-track'}, e);
}
function planView() {
 const cfg = L.settings, p = L.plan, max = Math.max(1, ...p.years.map(b => b.devices.length));
 const tb = h('tbody');
 for (const b of p.years) {
  tb.append(h('tr', {'data-level': b.key === 'overdue' && b.devices.length ? 'critical' : null},
   h('th', {scope: 'row', text: b.label}),
   h('td', {class: 'lc-bar-cell'}, bar(b.devices.length / max, b.key === 'overdue'), h('span', {text: String(b.devices.length)})),
   h('td', {text: b.devices.length ? money(b.cost, cfg.currency) || '—' : '—'}),
   h('td', {text: b.unpriced ? String(b.unpriced) : ''}),
   h('td', {class: 'lc-names', text: b.devices.slice(0, 40).join(', ') + (b.devices.length > 40 ? ' and ' + (b.devices.length - 40) + ' more' : '')})));
 }
 return [h('div', {class: 'tablewrap'}, h('table', {class: 'lc-table lc-plan'}, h('thead', {}, h('tr', {}, ...['When', 'Devices', 'Estimated cost', 'Without a cost', 'Devices to replace'].map(t => h('th', {text: t})))), tb)),
  h('p', {class: 'muted lc-note', text: `A device is due when it reaches its lifespan: ${cfg.lifespan_workstation} years for workstations and ${cfg.lifespan_server} for servers, unless it has its own. Costs come from each device, or the default per class in Settings. Schedule this plan as a PDF or CSV under Administration › Reports (“Hardware age & refresh plan”).`})];
}
function settingsView() {
 const cfg = L.settings, admin = !roPage() && !L.settings_read_only;
 const msg = h('span', {class: 'lc-msg', role: 'status'});
 const num = (k, min, max, step) => h('input', {type: 'number', min, max, step: step || 1, value: cfg[k] ?? '', disabled: !admin});
 const f = {lifespan_workstation: num('lifespan_workstation', 1, 15), lifespan_server: num('lifespan_server', 1, 15), warn_days: num('warn_days', 1, 365),
  plan_months: num('plan_months', 1, 60), cost_workstation: num('cost_workstation', 0, 10000000, '0.01'), cost_server: num('cost_server', 0, 10000000, '0.01'),
  currency: h('input', {type: 'text', maxlength: 3, placeholder: 'USD', value: cfg.currency || '', disabled: !admin})};
 const field = (label, el, hint) => h('label', {}, h('span', {text: label}), el, hint ? h('small', {text: hint}) : null);
 return [h('form', {class: 'lc-form lc-settings', onsubmit: e => {
  e.preventDefault();
  const s = {};
  for (const [k, el] of Object.entries(f)) s[k] = k === 'currency' ? el.value.trim().toUpperCase() : el.value === '' ? (k.startsWith('cost_') ? null : el.value) : Number(el.value);
  act(msg, {action: 'settings_save', settings: s}, load);
 }},
  h('div', {class: 'lc-grid'}, field('Workstation lifespan (years)', f.lifespan_workstation), field('Server lifespan (years)', f.lifespan_server),
   field('Warn before an end date (days)', f.warn_days, 'Warranties and licenses this close to their end count as ending soon and are notified once.'),
   field('Planning window (months)', f.plan_months, 'Devices that reach their lifespan within this window are due for refresh.'),
   field('Default workstation replacement cost', f.cost_workstation), field('Default server replacement cost', f.cost_server),
   field('Currency', f.currency, 'Three letters, such as USD or EUR. Shown next to every cost.')),
  admin ? h('div', {class: 'lc-actions', 'data-hx-change': true}, h('button', {type: 'submit', class: 'button', text: 'Save settings'}), msg) : h('p', {class: 'muted', text: 'Changing these needs the Settings permission.'})),
  h('p', {class: 'muted lc-note', text: 'Reminders: once a day at most, HyperX RMM sends one notification (Administration › Notifications) listing warranties and licenses that started ending soon or expired. Each one is notified once per stage.'})];
}
const VIEWS = {devices: ['Devices', devicesView], licenses: ['Licenses', licensesView], plan: ['Refresh plan', planView], settings: ['Settings', settingsView]};
function render() {
 const root = $('lc-root');
 if (!root) return;
 const live = $('lc-live');
 if (!L) { root.replaceChildren(h('p', {class: 'muted', text: failed ? 'Asset lifecycle data is unavailable right now.' : 'Loading…'})); if (live) live.textContent = failed ? 'Unavailable' : 'Loading…'; return; }
 if (live) live.textContent = L.summary.devices + ' devices · ' + L.summary.licenses + ' licenses';
 const tabs = h('div', {class: 'lc-tabs', role: 'tablist'}, ...Object.entries(VIEWS).map(([k, [label]]) => h('button', {type: 'button', role: 'tab', 'aria-selected': String(view === k),
  text: label, onclick: () => { view = k; editing = null; render(); }})));
 root.replaceChildren(kpis(), tabs, h('div', {class: 'lc-view'}, VIEWS[view][1]()));
}

// ------------------------------------------------------------ the device page's Lifecycle tab
let D = null, dHost = null, dFailed = false, dEditing = false;
function deviceName() { const m = /^#device\/([A-Za-z0-9][A-Za-z0-9-]{0,63})\//.exec(location.hash); return m ? m[1].toUpperCase() : null; }
async function loadDevice() {
 const name = deviceName();
 if (!name || !$('hd-lifecycle')) return;
 if (name !== dHost) { D = null; dEditing = false; dHost = name; renderDevice(); }
 try {
  const r = await fetch('/api/lifecycle/device?host=' + encodeURIComponent(name), {cache: 'no-store', credentials: 'same-origin'});
  if (!r.ok) throw Error();
  const d = await r.json();
  if (deviceName() !== name) return;
  D = d; dFailed = false;
 } catch (e) { dFailed = true; }
 if (!dEditing) renderDevice();
}
function renderDevice() {
 const root = $('hd-lifecycle');
 if (!root) return;
 if (!D) { root.replaceChildren(h('article', {class: 'panel hd-panel'}, h('h2', {text: 'Lifecycle'}), h('p', {text: dFailed ? 'Asset lifecycle data is unavailable right now.' : 'Loading…'}))); return; }
 const r = D.device, admin = !(D.read_only === true || (typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true));
 const head = h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Warranty, age and replacement'}), h('p', {text: 'Purchase and warranty details for this device, and when it is due for replacement. Changes are written to the audit log.'})),
  admin && !dEditing ? h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: r.recorded ? 'Edit' : 'Add purchase and warranty', onclick: () => { dEditing = true; renderDevice(); }}) : null);
 const body = admin && dEditing ? assetForm(r, D.settings, async () => { dEditing = false; await loadDevice(); renderDevice(); }, () => { dEditing = false; renderDevice(); }) : facts(r, D.settings);
 const lic = h('article', {class: 'panel hd-panel'}, h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Licenses assigned to this device'}), h('p', {text: 'Assign licenses under Protection › Asset lifecycle › Licenses.'}))),
  D.licenses.length ? h('ul', {class: 'lc-lics'}, ...D.licenses.map(l => h('li', {}, h('strong', {text: l.name}), l.vendor ? ' · ' + l.vendor : '', ' ', pill(l.status), l.expires ? h('small', {text: (l.status === 'expired' ? 'ended ' : 'ends ') + fmtDay(l.expires)}) : null)))
   : h('p', {class: 'muted', text: 'No license is assigned to this device.'}));
 root.replaceChildren(h('article', {class: 'panel hd-panel'}, head, body), lic);
}

function onRoute() {
 if (location.hash === '#lifecycle') { render(); load(); }
 if (deviceName()) loadDevice(); else { dHost = null; D = null; dEditing = false; }
}
function init() {
 window.addEventListener('hashchange', onRoute);
 window.addEventListener('hx-role', () => { if (location.hash === '#lifecycle') render(); if (deviceName()) renderDevice(); });
 setInterval(() => { if (!document.hidden && location.hash === '#lifecycle' && !editing) load(); }, 60000);
 onRoute();
}
window.hxLifecycle = {reload: () => { load(); loadDevice(); }};
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
