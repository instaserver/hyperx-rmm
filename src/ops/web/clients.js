/* HX CLIENTS 1.0: clients and sites (multi-tenancy).
 * Devices › Clients & sites (#clients) lists clients, their sites and devices; Administrators add, rename and delete
 * them and move devices (one by one or a whole device group). The header gets a client switcher: picking a client
 * narrows every page to its devices (a cookie the services read; a view filter, not a permission). People whose role is
 * limited to clients only ever see those clients. Data: GET /api/clients (hxclients.snapshot), changes: POST /api/clients.
 * HX CUSTOM FIELDS 1.1: each client card shows its client field values; Administrators fill them in under Change. */
(() => {
'use strict';
const $ = id => document.getElementById(id);
const COOKIE = '__Host-hxclient';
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
let S = null, failed = false, loading = null, filter = '', chosen = new Set(), openClient = null;
const admin = () => !!(S && S.can_edit) && !(typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true);
const clientById = id => S && S.clients.find(c => c.id === id);
const siteName = (c, id) => ((c && c.sites.find(s => s.id === id)) || {}).name || '';
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;

async function load() {
 if (loading) return loading;
 loading = (async () => {
  try {
   const r = await fetch('/api/clients', {cache: 'no-store', credentials: 'same-origin'});
   if (!r.ok) throw Error();
   S = await r.json(); failed = false;
  } catch (e) { failed = true; }
  finally { loading = null; }
  renderSwitch();
  if (location.hash === '#clients') renderPage();
  window.dispatchEvent(new Event('hx-clients'));
 })();
 return loading;
}
async function post(body) {
 const r = await fetch('/api/clients', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json', 'X-HX-Clients': '1'}, body: JSON.stringify(body)});
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (!r.ok) throw Error(j.error || 'The change was not saved (' + r.status + ')');
 return j;
}
async function act(msg, body, done) {
 msg.textContent = 'Saving…'; msg.className = 'cx-msg';
 try { const r = await post(body); msg.textContent = 'Saved'; if (done) done(r); await load(); renderPage(); }
 catch (e) { msg.textContent = e.message; msg.className = 'cx-msg cx-bad'; }
}

// ------------------------------------------------------------ header switcher
function setClient(id) {
 document.cookie = id ? `${COOKIE}=${id}; Path=/; Secure; SameSite=Strict; Max-Age=31536000` : `${COOKIE}=; Path=/; Secure; SameSite=Strict; Max-Age=0`;
 location.reload();
}
function renderSwitch() {
 const right = document.querySelector('header.top .headright');
 if (!right || !S) return;
 document.body.classList.toggle('hx-client-limited', !!S.limited);   // whole-server pages are refused to this role: hide their links
 let box = $('hx-client-switch');
 const show = S.clients.length > 1 || S.limited;
 if (!show) { if (box) box.remove(); document.body.classList.remove('hx-client-view'); return; }
 if (!box) {
  box = h('label', {id: 'hx-client-switch', class: 'cx-switch', title: 'Show one client only'});
  right.prepend(box);
 }
 const sel = h('select', {'aria-label': 'Client'},
  !S.limited || S.clients.length > 1 ? h('option', {value: '', text: S.limited ? 'All my clients' : 'All clients'}) : null,
  ...S.clients.map(c => h('option', {value: String(c.id), text: c.name})));
 sel.value = S.selected && clientById(S.selected) ? String(S.selected) : '';
 sel.addEventListener('change', () => setClient(sel.value));
 box.replaceChildren(h('span', {class: 'cx-switch-label', text: 'Client'}), sel);
 document.body.classList.toggle('hx-client-view', !!S.selected && !!clientById(S.selected));
}

// ------------------------------------------------------------ page
function confirmDelete(c, msg) {
 const typed = prompt(`Delete ${c.name}? Its ${plural(c.devices, 'device')} move to Default and its sites are deleted. Type the client name to confirm.`);
 if (typed === null) return;
 act(msg, {action: 'client_delete', id: c.id, confirm: typed}, () => { if (S.selected === c.id) setClient(''); });
}
function clientForm(c, msg) {
 const name = h('input', {type: 'text', maxlength: 60, required: true, placeholder: 'Client name, e.g. Example Dental', value: c ? c.name : '', 'aria-label': 'Client name'});
 const notes = h('input', {type: 'text', maxlength: 300, placeholder: 'Notes (contract, contact role, hours)', value: c ? c.notes : '', 'aria-label': 'Notes'});
 const f = h('form', {class: 'cx-inline', 'data-hx-change': true}, name, notes, h('button', {type: 'submit', class: 'button', text: c ? 'Save' : 'Add client'}));
 f.addEventListener('submit', e => { e.preventDefault(); act(msg, {action: 'client_save', id: c ? c.id : undefined, name: name.value, notes: notes.value}, () => { openClient = null; }); });
 return f;
}
function siteForm(c, msg) {
 const name = h('input', {type: 'text', maxlength: 60, required: true, placeholder: 'New site, e.g. Main office', 'aria-label': 'Site name'});
 const f = h('form', {class: 'cx-inline', 'data-hx-change': true}, name, h('button', {type: 'submit', class: 'button secondary', text: 'Add site'}));
 f.addEventListener('submit', e => { e.preventDefault(); act(msg, {action: 'site_save', client: c.id, name: name.value}); });
 return f;
}
// HX CUSTOM FIELDS 1.1 ------------------------------------------------------
const fieldText = (f, v) => v === undefined || v === '' ? '—' : f.type === 'yesno' ? (v === 'yes' ? 'Yes' : 'No') : v;
function fieldsView(c) {
 const defs = S.fields || [];
 if (!defs.length) return null;
 return h('dl', {class: 'cx-fields'}, ...defs.flatMap(f => [h('dt', {text: f.label}), h('dd', {text: fieldText(f, (c.fields || {})[f.key])})]));
}
function fieldsForm(c, msg) {
 const defs = S.fields || [];
 if (!defs.length) return h('p', {class: 'cx-none'}, 'No client fields yet. Add them under ', h('a', {href: '#groups', text: 'Groups & tags'}), ' (Per client).');
 const f = h('form', {class: 'cx-fieldform', 'data-hx-change': true});
 for (const d of defs) {
  const v = (c.fields || {})[d.key] || '', id = `cx-f-${c.id}-${d.key}`;
  let input;
  if (d.type === 'choice' || d.type === 'yesno') {
   const opts = d.type === 'yesno' ? [['yes', 'Yes'], ['no', 'No']] : d.choices.map(x => [x, x]);
   input = h('select', {id, 'data-key': d.key}, h('option', {value: '', text: '—'}), ...opts.map(([o, l]) => { const e = h('option', {value: o, text: l}); if (o === v) e.selected = true; return e; }));
  } else input = h('input', {id, 'data-key': d.key, type: d.type === 'number' ? 'number' : d.type === 'date' ? 'date' : 'text', step: d.type === 'number' ? 'any' : null, maxlength: 500, value: v});
  f.append(h('label', {for: id, text: d.label}), input);
 }
 f.append(h('div', {}, h('button', {type: 'submit', class: 'button secondary', text: 'Save fields'})));
 f.addEventListener('submit', e => {
  e.preventDefault();
  const values = {};
  for (const x of f.querySelectorAll('[data-key]')) values[x.dataset.key] = x.value.trim();
  act(msg, {action: 'fields_set', id: c.id, values});
 });
 return f;
}
function clientsPanel() {
 const msg = h('span', {class: 'cx-msg', role: 'status'});
 const cards = S.clients.map(c => {
  const edit = openClient === c.id;
  const sites = c.sites.length ? h('div', {class: 'cx-sites'}, ...c.sites.map(s => h('span', {class: 'cx-site'}, s.name, h('small', {text: ' ' + s.devices}),
   admin() && edit ? h('button', {type: 'button', class: 'cx-x', title: 'Delete site', 'aria-label': 'Delete site ' + s.name, 'data-hx-change': true,
    onclick: () => { if (confirm(`Delete the site ${s.name}? Its devices stay with ${c.name}.`)) act(msg, {action: 'site_delete', id: s.id}); }}, '×') : null)))
   : h('p', {class: 'cx-none', text: 'No sites'});
  return h('article', {class: 'cx-card' + (S.selected === c.id ? ' cx-current' : '')},
   h('div', {class: 'cx-card-head'},
    h('div', {}, h('h3', {text: c.name}), c.id === S.default ? h('span', {class: 'cx-badge', text: 'Default'}) : null,
     c.notes ? h('p', {class: 'cx-notes', text: c.notes}) : null),
    h('div', {class: 'cx-count'}, h('b', {text: c.devices}), h('small', {text: c.devices === 1 ? 'device' : 'devices'}))),
   sites,
   edit ? null : fieldsView(c),
   h('div', {class: 'cx-actions'},
    h('button', {type: 'button', class: 'button secondary', text: S.selected === c.id ? 'Showing this client' : 'Show only this client', disabled: S.selected === c.id, onclick: () => setClient(String(c.id))}),
    admin() ? h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: edit ? 'Close' : 'Change', onclick: () => { openClient = edit ? null : c.id; renderPage(); }}) : null,
    admin() && edit && c.id !== S.default ? h('button', {type: 'button', class: 'button secondary danger', 'data-hx-change': true, text: 'Delete', onclick: () => confirmDelete(c, msg)}) : null),
   admin() && edit ? h('div', {class: 'cx-edit'}, clientForm(c, msg), siteForm(c, msg), fieldsForm(c, msg)) : null);
 });
 return h('article', {class: 'panel cx-panel'},
  h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Clients'}),
   h('p', {text: S.limited ? 'The clients your role covers.' : 'Each device belongs to one client and, optionally, one of its sites. Devices nobody moved stay with Default. Roles limited to clients see only those clients, everywhere.'})), msg),
  admin() ? clientForm(null, msg) : null,
  h('div', {class: 'cx-grid'}, ...cards));
}
function devicesPanel() {
 const msg = h('span', {class: 'cx-msg', role: 'status'});
 const names = Object.keys(S.devices).sort((a, b) => a.localeCompare(b));
 const list = h('tbody');
 const count = h('span', {class: 'cx-muted'});
 const draw = () => {
  const q = filter.toLowerCase();
  const rows = names.filter(n => {
   const d = S.devices[n], c = clientById(d.client);
   return !q || n.toLowerCase().includes(q) || (c && c.name.toLowerCase().includes(q)) || siteName(c, d.site).toLowerCase().includes(q);
  });
  list.replaceChildren(...rows.slice(0, 1000).map(n => {
   const d = S.devices[n], c = clientById(d.client);
   const cb = admin() ? h('input', {type: 'checkbox', 'aria-label': 'Select ' + n, 'data-hx-change': true}) : null;
   if (cb) { cb.checked = chosen.has(n); cb.addEventListener('change', () => { cb.checked ? chosen.add(n) : chosen.delete(n); count.textContent = chosen.size + ' selected'; }); }
   return h('tr', {}, admin() ? h('td', {class: 'cx-pick'}, cb) : null,
    h('td', {}, h('a', {href: '#device/' + encodeURIComponent(n) + '/agents', text: n}), d.enrolled ? null : h('small', {class: 'cx-muted', text: ' not enrolled'})),
    h('td', {text: c ? c.name : 'Client #' + d.client}), h('td', {text: siteName(c, d.site) || '—'}));
  }));
  count.textContent = admin() ? chosen.size + ' selected' : plural(rows.length, 'device');
 };
 const search = h('input', {type: 'search', placeholder: 'Filter by device, client or site', value: filter, 'aria-label': 'Filter devices'});
 search.addEventListener('input', () => { filter = search.value; draw(); });
 let move = null;
 if (admin()) {
  const cl = h('select', {'aria-label': 'Move to client'}, ...S.clients.map(c => h('option', {value: String(c.id), text: c.name})));
  const st = h('select', {'aria-label': 'Site'});
  const fillSites = () => { const c = clientById(Number(cl.value)); st.replaceChildren(h('option', {value: '', text: 'No site'}), ...(c ? c.sites : []).map(s => h('option', {value: String(s.id), text: s.name}))); };
  cl.addEventListener('change', fillSites); fillSites();
  const groups = (window.hxGroups && window.hxGroups.data && window.hxGroups.data.groups) || [];
  const grp = h('select', {'aria-label': 'Device group'}, h('option', {value: '', text: 'the selected devices'}), ...groups.map(g => h('option', {value: String(g.id), text: 'every device in ' + g.name})));
  move = h('form', {class: 'cx-inline cx-move', 'data-hx-change': true}, h('span', {text: 'Move'}), grp, h('span', {text: 'to'}), cl, st, h('button', {type: 'submit', class: 'button', text: 'Move'}));
  move.addEventListener('submit', e => {
   e.preventDefault();
   const site = st.value ? Number(st.value) : null, client = Number(cl.value);
   if (grp.value) act(msg, {action: 'assign_group', group: Number(grp.value), client, site});
   else if (!chosen.size) { msg.textContent = 'Tick the devices to move first'; msg.className = 'cx-msg cx-bad'; }
   else act(msg, {action: 'assign', hosts: [...chosen], client, site}, () => chosen.clear());
  });
 }
 const table = h('div', {class: 'cx-tablewrap'}, h('table', {class: 'cx-table'},
  h('thead', {}, h('tr', {}, admin() ? h('th', {}, '') : null, ...['Device', 'Client', 'Site'].map(x => h('th', {text: x})))), list));
 draw();
 return h('article', {class: 'panel cx-panel'},
  h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Devices'}), h('p', {text: admin() ? 'Tick devices and move them to a client and site, or move a whole device group at once. New devices start in Default.' : 'Which client and site each device belongs to.'})), msg),
  h('div', {class: 'cx-inline'}, search, count), move, names.length ? table : h('p', {class: 'cx-none', text: 'No devices yet.'}));
}
function changesPanel() {
 if (!S.changes || !S.changes.length) return null;
 return h('details', {class: 'panel cx-panel'}, h('summary', {text: 'Recent changes'}),
  h('ul', {class: 'cx-changes'}, ...S.changes.map(c => h('li', {}, h('time', {text: new Date(c.ts * 1000).toLocaleString()}), ' ', h('span', {text: c.actor.split(' @ ')[0]}), ': ', c.summary))));
}
function renderPage() {
 const root = $('cx-root'), live = $('cx-live');
 if (!root) return;
 if (live) { live.textContent = !S ? (failed ? 'Unavailable' : 'Loading…') : `${plural(S.clients.length, 'client')} · ${plural(Object.keys(S.devices).length, 'device')}`; live.className = 'af-tag ' + (S ? 'af-good' : failed ? 'af-warn' : ''); }
 if (!S) { root.replaceChildren(h('div', {class: 'empty', text: failed ? 'Clients are unavailable. Check hyperx-rmm-ops.service.' : 'Loading…'})); return; }
 root.replaceChildren(...[clientsPanel(), devicesPanel(), changesPanel()].filter(Boolean));
}
function onRoute() { if (location.hash === '#clients') { renderPage(); load(); } }
window.hxClients = {get data() { return S; }, reload: load};
function init() {
 window.addEventListener('hashchange', onRoute);
 window.addEventListener('hx-role', () => { renderSwitch(); if (location.hash === '#clients') renderPage(); });
 load();
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
