/* HX ACCOUNTING 1.0: Accounting export (#accounting). Billable time of a month as files that QuickBooks Online,
 * QuickBooks Desktop and Xero import: invoices per client (QuickBooks Online, Xero) or time activities (QuickBooks
 * Desktop). Data: GET /api/accounting?target=&month= (hxaccounting.snapshot), changes and files: POST /api/accounting
 * (hxaccounting.apply). */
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
const thisMonth = () => { const d = new Date(); return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0'); };
const lastMonth = () => { const d = new Date(); d.setDate(1); d.setMonth(d.getMonth() - 1); return d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0'); };
let S = null, err = '', target = localStorage.getItem('hx-acct-target') || 'qbo', month = lastMonth(), again = false, picked = null, view = 'export';
const readOnly = () => typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true;
const canExport = () => !!(S && S.can_export) && !readOnly();
const canSettings = () => !!(S && S.can_settings) && !readOnly();
const hours = m => (Math.round((m || 0) / 60 * 100) / 100).toFixed(2) + ' h';
const money = (cents, cur) => { try { return new Intl.NumberFormat(undefined, {style: 'currency', currency: cur || 'USD'}).format((cents || 0) / 100); } catch (e) { return ((cents || 0) / 100).toFixed(2) + ' ' + cur; } };
const when = t => t ? new Date(t * 1000).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'}) : '';
const STATE = {new: 'Ready', changed: 'Changed since export', exported: 'Exported', nothing: 'Nothing to bill', skipped: 'Left out'};
const HOWTO = {
 qbo: ['In QuickBooks Online, open Settings (gear) › Import data › Invoices.', 'Upload the file, pick the date format shown under Export settings, and check the field mapping (the columns already use the QuickBooks names).',
       'Customers and the product or service must already exist with exactly these names; otherwise QuickBooks offers to add them.', 'QuickBooks Online takes up to 100 invoices and 1,000 rows per file, and Intuit does not offer invoice import on a company with sales tax turned on: there, enter the invoices from the list above.'],
 xero: ['In Xero, open Business › Invoices › Import.', 'Choose the file. Xero reads the columns of its own sales invoice template and creates the invoices as drafts.', 'Review and approve the drafts. The contact name must match an existing contact exactly, or Xero creates a new one.', 'The account code and tax rate come from Export settings and must exist in your chart of accounts.'],
 qbd: ['In QuickBooks Desktop, open File › Utilities › Import › IIF Files and choose the file.', 'Every billable entry becomes a time activity for the customer and employee, marked billable. Create the invoice with Invoice for Time & Expenses.', 'Customers, employees and the service item must exist with exactly these names. Map technicians to employees under Export settings.', 'Import each file once: QuickBooks adds the activities again on a second import.']
};

async function load() {
 try {
  const q = new URLSearchParams({target, month});
  const r = await fetch('/api/accounting?' + q, {cache: 'no-store', credentials: 'same-origin'});
  let j = {}; try { j = await r.json(); } catch (e) { /* not JSON */ }
  if (!r.ok) throw Error(j.error || (r.status === 403 ? 'Not available to your role' : 'The accounting export cannot be read (' + r.status + ')'));
  S = j; err = ''; picked = null;
 } catch (e) { err = e.message; }
 render();
}
async function post(body) {
 const r = await fetch('/api/accounting', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json', 'X-HX-Accounting': '1'}, body: JSON.stringify(body)});
 let j = {}; try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (!r.ok) throw Error(j.error || 'The change was not saved (' + r.status + ')');
 return j;
}
async function act(msg, body, done) {
 msg.textContent = 'Saving…'; msg.className = 'ac-msg';
 try { const j = await post(body); if (done) done(j); await load(); const m = document.querySelector('#ac-root [data-ac-msg="' + msg.dataset.acMsg + '"]'); if (m) m.textContent = j.summary || 'Saved'; }
 catch (e) { msg.textContent = e.message; msg.className = 'ac-msg ac-bad'; }
}
function download(j) {
 const url = URL.createObjectURL(new Blob([j.content], {type: j.mime}));
 const a = h('a', {href: url, download: j.file}); document.body.append(a); a.click(); a.remove();
 setTimeout(() => URL.revokeObjectURL(url), 30000);
}

function toolbar() {
 const t = h('select', {'aria-label': 'Accounting product'}, ...S.targets.map(x => h('option', {value: x.id, text: x.name})));
 t.value = target;
 t.addEventListener('change', () => { target = t.value; localStorage.setItem('hx-acct-target', target); load(); });
 const m = h('input', {type: 'month', value: month, max: thisMonth(), 'aria-label': 'Month'});
 m.addEventListener('change', () => { if (m.value) { month = m.value; load(); } });
 const tabs = h('div', {class: 'ac-tabs', role: 'tablist'}, ...[['export', 'Export'], ['customers', 'Customers'], ['settings', 'Export settings'], ['history', 'History']].map(([k, label]) =>
  h('button', {type: 'button', role: 'tab', class: 'ac-tab', 'aria-selected': String(view === k), text: label, onclick: () => { view = k; render(); }})));
 return h('div', {class: 'ac-toolbar'}, tabs, view === 'export' ? h('div', {class: 'ac-pick'}, h('label', {}, 'Export to ', t), h('label', {}, 'Month ', m)) : null);
}

function exportPanel() {
 const P = S.preview, cur = P.currency, invoices = P.target !== 'qbd';
 const ready = P.clients.filter(c => c.state === 'new' || c.state === 'changed' || (again && c.state === 'exported'));
 if (picked === null) picked = new Set(ready.map(c => c.client));
 const msg = h('span', {class: 'ac-msg', role: 'status', 'data-ac-msg': 'export'});
 const rows = P.clients.map(c => {
  const on = ready.includes(c);
  const box = h('input', {type: 'checkbox', checked: on && picked.has(c.client), disabled: !on || !canExport(), 'aria-label': 'Export ' + c.name});
  box.addEventListener('change', () => { if (box.checked) picked.add(c.client); else picked.delete(c.client); });
  const detail = invoices ? c.lines.map(l => h('div', {class: 'ac-line'}, h('span', {text: l.description}), h('span', {class: 'ac-num', text: (Math.round(l.quantity * 100) / 100) + ' h × ' + money(l.rate, cur)})))
                          : (c.activities || []).slice(0, 8).map(a => h('div', {class: 'ac-line'}, h('span', {text: a.date + ' · ' + a.employee + ' · ' + a.note}), h('span', {class: 'ac-num', text: hours(a.minutes) + (a.billable ? '' : ' (not billable)')})));
  if (!invoices && (c.activities || []).length > 8) detail.push(h('div', {class: 'ac-muted', text: '…and ' + (c.activities.length - 8) + ' more'}));
  return h('tr', {'data-state': c.state},
   h('td', {}, box),
   h('td', {}, h('b', {text: c.customer}), c.customer !== c.name ? h('div', {class: 'ac-muted', text: 'HyperX RMM client: ' + c.name}) : null, ...detail),
   h('td', {class: 'ac-num', text: hours(c.billable_minutes)}),
   h('td', {class: 'ac-num', text: c.contract_minutes ? hours(c.contract_minutes) : '—'}),
   h('td', {class: 'ac-num', text: invoices ? (c.total ? money(c.total, cur) : '—') : String((c.activities || []).length)}),
   h('td', {}, h('span', {class: 'ac-chip', 'data-state': c.state, text: STATE[c.state]}), c.exported ? h('div', {class: 'ac-muted', text: (c.exported.invoice ? c.exported.invoice + ', ' : '') + when(c.exported.at) + ' by ' + c.exported.actor}) : null));
 });
 const againBox = h('input', {type: 'checkbox', checked: again, disabled: !canExport()});
 againBox.addEventListener('change', () => { again = againBox.checked; picked = null; render(); });
 const go = h('button', {type: 'button', class: 'button', text: 'Make ' + P.target_name + ' file', disabled: !canExport() || !ready.length});
 go.addEventListener('click', () => {
  const clients = [...picked].filter(id => ready.some(c => c.client === id));
  if (!clients.length) { msg.textContent = 'Tick at least one client.'; msg.className = 'ac-msg ac-bad'; return; }
  act(msg, {action: 'export', target: P.target, month: P.month, clients, again}, download);
 });
 const total = ready.filter(c => picked.has(c.client)).reduce((s, c) => s + c.total, 0);
 const table = P.clients.length ? h('table', {class: 'ac-table'}, h('thead', {}, h('tr', {}, h('th', {}, ''), h('th', {text: invoices ? 'Customer and invoice lines' : 'Customer and time activities'}), h('th', {text: 'Billable'}), h('th', {text: 'Contract'}), h('th', {text: invoices ? 'Invoice total' : 'Activities'}), h('th', {text: 'Status'}))), h('tbody', {}, ...rows))
                                : h('p', {class: 'ac-muted', text: 'No time was logged on tickets in ' + P.month + '. Log time on a ticket under Tickets, then come back here.'});
 return h('article', {class: 'panel ac-panel'},
  h('h2', {text: P.target_name + ', ' + P.month}),
  h('p', {class: 'ac-muted', text: invoices ? 'One invoice per client, dated ' + P.invoice_date + ', due ' + P.due_date + '. Numbers are given out when you make the file (next: ' + P.settings.invoice_prefix + P.settings.next_number + '). Amounts in ' + cur + ', from the rates and contract hours under Tickets › SLA plans & rates.'
                                                : 'One time activity per billable entry, rounded like the billing summary. QuickBooks Desktop applies its own rates and does the invoicing.'}),
  table,
  P.limits && ready.length > P.limits.invoices ? h('p', {class: 'ac-warn', text: 'QuickBooks Online takes up to ' + P.limits.invoices + ' invoices per file: tick fewer clients and make several files.'}) : null,
  canExport() ? h('div', {class: 'ac-actions'}, go, h('label', {class: 'ac-check'}, againBox, ' Export again (clients already exported for this month)'), invoices && ready.length ? h('span', {class: 'ac-muted', text: 'Ticked: ' + money(total, cur)}) : null, msg)
              : h('p', {class: 'ac-muted', text: readOnly() ? 'Read-only view.' : 'Making a file needs the Tickets and time permission.'}),
  h('h3', {text: 'Import it'}), h('ol', {class: 'ac-howto'}, ...HOWTO[P.target].map(t => h('li', {text: t}))));
}

function customersPanel() {
 const ro = !canSettings();
 const rows = S.customers.map(c => {
  const msg = h('span', {class: 'ac-msg', role: 'status', 'data-ac-msg': 'c' + c.client});
  const name = h('input', {type: 'text', value: c.customer, placeholder: c.name, maxlength: 100, disabled: ro, 'aria-label': 'Customer name for ' + c.name});
  const mail = h('input', {type: 'email', value: c.email, maxlength: 254, disabled: ro, 'aria-label': 'Invoice e-mail for ' + c.name});
  const skip = h('input', {type: 'checkbox', checked: c.skip, disabled: ro, 'aria-label': 'Leave ' + c.name + ' out'});
  const save = ro ? null : h('button', {type: 'button', class: 'button secondary', text: 'Save', onclick: () => act(msg, {action: 'customer_save', client: c.client, customer: name.value, email: mail.value, skip: skip.checked})});
  return h('tr', {}, h('td', {text: c.name}), h('td', {}, name), h('td', {}, mail), h('td', {}, skip), h('td', {}, save, msg));
 });
 return h('article', {class: 'panel ac-panel'}, h('h2', {text: 'Customers'}),
  h('p', {class: 'ac-muted', text: 'The name of each client in QuickBooks or Xero. It must match the customer or contact exactly; empty uses the HyperX RMM name. For a QuickBooks Desktop job, write Customer:Job. The e-mail goes into the Xero file. Tick "Leave out" for clients you never bill.'}),
  h('table', {class: 'ac-table'}, h('thead', {}, h('tr', {}, h('th', {text: 'Client'}), h('th', {text: 'Customer name'}), h('th', {text: 'Invoice e-mail'}), h('th', {text: 'Leave out'}), h('th', {}, ''))), h('tbody', {}, ...rows)),
  ro ? h('p', {class: 'ac-muted', text: 'Changing customer names needs the Settings permission.'}) : null);
}

function settingsPanel() {
 const st = S.preview.settings, ro = !canSettings(), msg = h('span', {class: 'ac-msg', role: 'status', 'data-ac-msg': 'settings'});
 const inp = (k, attrs) => h('input', {value: st[k], disabled: ro, ...attrs});
 const prefix = inp('invoice_prefix', {type: 'text', maxlength: 12}), next = inp('next_number', {type: 'number', min: 1, step: 1}), due = inp('due_days', {type: 'number', min: 0, max: 365});
 const item = inp('item', {type: 'text', maxlength: 100}), acc = inp('xero_account', {type: 'text', maxlength: 40}), tax = inp('xero_tax', {type: 'text', maxlength: 40});
 const sel = (k, opts) => { const s = h('select', {disabled: ro}, ...opts.map(([v, t]) => h('option', {value: v, text: t}))); s.value = st[k]; return s; };
 const detail = sel('detail', [['ticket', 'One line per ticket'], ['month', 'One line for the month']]);
 const fmt = sel('date_format', [['mdy', 'MM/DD/YYYY'], ['dmy', 'DD/MM/YYYY'], ['ymd', 'YYYY-MM-DD']]);
 const nb = h('input', {type: 'checkbox', checked: st.qbd_nonbillable, disabled: ro});
 const emp = h('textarea', {rows: 4, disabled: ro, placeholder: 'ann = Smith, Ann', value: Object.entries(st.employees || {}).map(([k, v]) => k + ' = ' + v).join('\n')});
 const form = h('form', {class: 'ac-form', 'data-hx-change': true},
  h('h3', {text: 'Invoices (QuickBooks Online and Xero)'}),
  h('div', {class: 'ac-row'}, h('label', {}, 'Invoice number prefix', prefix), h('label', {}, 'Next invoice number', next), h('label', {}, 'Payment terms (days)', due), h('label', {}, 'Dates in the file', fmt)),
  h('div', {class: 'ac-row'}, h('label', {}, 'Product or service', item), h('label', {}, 'Invoice lines', detail)),
  h('h3', {text: 'Xero'}),
  h('div', {class: 'ac-row'}, h('label', {}, 'Sales account code', acc), h('label', {}, 'Tax rate (as named in Xero)', tax)),
  h('h3', {text: 'QuickBooks Desktop'}),
  h('label', {class: 'ac-check'}, nb, ' Also export non-billable time (marked not billable, for payroll)'),
  h('label', {}, 'Technicians and QuickBooks employees, one per line: technician = employee (empty: the technician\'s user name)', emp),
  ro ? h('p', {class: 'ac-muted', text: 'Changing export settings needs the Settings permission.'}) : h('div', {class: 'ac-actions'}, h('button', {type: 'submit', class: 'button', text: 'Save'}), msg));
 form.addEventListener('submit', e => {
  e.preventDefault();
  const employees = {};
  for (const line of emp.value.split('\n')) { const i = line.indexOf('='); if (i > 0 && line.slice(0, i).trim()) employees[line.slice(0, i).trim()] = line.slice(i + 1).trim(); }
  act(msg, {action: 'settings_save', settings: {invoice_prefix: prefix.value, next_number: Number(next.value), due_days: Number(due.value), item: item.value, detail: detail.value,
   date_format: fmt.value, xero_account: acc.value, xero_tax: tax.value, qbd_nonbillable: nb.checked, employees}});
 });
 return h('article', {class: 'panel ac-panel'}, h('h2', {text: 'Export settings'}), form);
}

function historyPanel() {
 const name = id => (S.targets.find(t => t.id === id) || {name: id}).name;
 return h('article', {class: 'panel ac-panel'}, h('h2', {text: 'History'}),
  S.history.length ? h('table', {class: 'ac-table'}, h('thead', {}, h('tr', {}, ...['When', 'Who', 'Product', 'Month', 'Customer', 'Invoice', 'Billable', 'Amount'].map(t => h('th', {text: t})))),
   h('tbody', {}, ...S.history.map(x => h('tr', {}, h('td', {text: when(x.at)}), h('td', {text: x.actor}), h('td', {text: name(x.target)}), h('td', {text: x.month}), h('td', {text: x.customer}),
    h('td', {text: x.invoice || '—'}), h('td', {class: 'ac-num', text: hours(x.billable_minutes)}), h('td', {class: 'ac-num', text: x.amount ? money(x.amount, S.preview.currency) : '—'})))))
   : h('p', {class: 'ac-muted', text: 'No file has been made yet.'}));
}

function render() {
 const root = $('ac-root');
 if (!root || location.hash !== '#accounting') return;
 if (err) { root.replaceChildren(h('article', {class: 'panel'}, h('p', {class: 'ac-bad', text: err}), h('button', {type: 'button', class: 'button secondary', text: 'Try again', onclick: load}))); return; }
 if (!S) { root.replaceChildren(h('p', {class: 'ac-muted', text: 'Loading…'})); return; }
 const body = view === 'customers' ? customersPanel() : view === 'settings' ? settingsPanel() : view === 'history' ? historyPanel() : exportPanel();
 root.replaceChildren(toolbar(), body);
}
function onRoute() { if (location.hash === '#accounting') { render(); load(); } }
window.addEventListener('hashchange', onRoute);
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', onRoute); else onRoute();
})();
