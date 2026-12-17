/* HX DEVICE GROUPS 1.0.0: tags, static and dynamic device groups, custom fields.
 * HX CUSTOM FIELDS 1.1: fields for clients as well as devices (values on Clients & sites), rules on client fields,
 * "Scripts may write", and the device's client fields shown read-only on its page.
 * Devices › Groups & tags (#groups) manages them; All devices gets group and tag filters and a Tags column; the device
 * page gets a "Tags, groups & custom fields" panel. Data: GET /api/groups (hxgroups.snapshot), changes: POST /api/groups.
 * Read-only users see everything and get no change controls (the server refuses their changes anyway). Change controls
 * carry data-hx-change so the shared Read-only view hides them too. */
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
const OP_NAMES = {is: 'is', is_not: 'is not', contains: 'contains', not_contains: 'does not contain', matches: 'matches', not_matches: 'does not match',
 has: 'has tag', lacks: 'does not have tag', empty: 'is empty', not_empty: 'is not empty', gt: 'is more than', lt: 'is less than'};
const BASE_NAMES = {platform: 'Platform', os: 'Operating system', name: 'Device name', tag: 'Tag'};
const TYPE_NAMES = {text: 'Text', number: 'Number', date: 'Date', yesno: 'Yes / no', choice: 'List of choices'};
const PLATFORMS = {windows: 'Windows', linux: 'Linux'};
let S = null, failed = false, loading = null, editing = null, previewSeq = 0, previewTimer = 0, deviceOpen = null;
const pick = {group: '', tag: ''};
const ro = () => !S || S.read_only === true || (typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true);
const groupById = id => S && S.groups.find(g => g.id === id);
const info = name => (S && S.devices[name]) || {tags: [], groups: [], fields: {}};
const tagColor = name => (S && S.tags.find(t => t.name.toLowerCase() === String(name).toLowerCase()) || {}).color || 'slate';
const chip = (name, extra) => h('span', {class: 'gx-chip gx-c-' + tagColor(name), title: 'Tag'}, name, extra);
const clientFields = () => (S && S.client_fields) || [];
const fieldName = f => f.startsWith('field:') ? ((S.fields.find(x => x.key === f.slice(6)) || {}).label || f.slice(6))
 : f.startsWith('client_field:') ? 'Client field ' + ((clientFields().find(x => x.key === f.slice(13)) || {}).label || f.slice(13)) : BASE_NAMES[f] || f;
function ruleText(rules) {
 if (!rules) return '';
 return rules.conditions.map(c => {
  const v = c.field === 'platform' ? PLATFORMS[c.value] || c.value : c.value;
  if (c.field === 'tag') return (c.op === 'has' ? 'Has tag “' : 'Does not have tag “') + v + '”';
  return `${fieldName(c.field)} ${OP_NAMES[c.op] || c.op}${c.op === 'empty' || c.op === 'not_empty' ? '' : ' “' + v + '”'}`;
 }).join(rules.match === 'any' ? ' or ' : ' and ');
}

// ------------------------------------------------------------ data
async function load() {
 if (loading) return loading;
 loading = (async () => {
  try {
   const r = await fetch('/api/groups', {cache: 'no-store', credentials: 'same-origin'});
   if (!r.ok) throw Error();
   S = await r.json(); failed = false;
  } catch (e) { failed = true; }
  finally { loading = null; }
  renderAll();
 })();
 return loading;
}
async function post(body) {
 const r = await fetch('/api/groups', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json', 'X-HX-Groups': '1'}, body: JSON.stringify(body)});
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (!r.ok) throw Error(j.error || (r.status === 403 ? 'Read-only access: ask a HyperX RMM administrator to make this change' : 'The change was not saved (HTTP ' + r.status + ')'));
 await load();
 return j;
}
// Runs a change and shows its outcome next to the control that started it.
async function act(msg, body, done) {
 msg.textContent = 'Saving…'; msg.className = 'gx-msg';
 try { const j = await post(body); msg.textContent = 'Saved.'; msg.className = 'gx-msg gx-ok'; if (done) done(j); setTimeout(() => { if (msg.textContent === 'Saved.') msg.textContent = ''; }, 2500); }
 catch (e) { msg.textContent = e.message; msg.className = 'gx-msg gx-err'; }
}
// A delete button that asks once more in place instead of a browser dialog.
function confirmButton(label, run) {
 let armed = 0;
 const b = h('button', {type: 'button', class: 'button secondary gx-danger', 'data-hx-change': true, text: label, onclick: () => {
  if (armed) { clearTimeout(armed); armed = 0; run(); return; }
  b.textContent = 'Click again to confirm'; armed = setTimeout(() => { armed = 0; b.textContent = label; }, 4000);
 }});
 return b;
}

// ------------------------------------------------------------ All devices: filters and Tags column
function match(name) {
 if (!S) return true;
 if (pick.group) { const g = groupById(Number(pick.group)); if (!g || !g.members.includes(name)) return false; }
 if (pick.tag && !info(name).tags.some(t => t.toLowerCase() === pick.tag.toLowerCase())) return false;
 return true;
}
function cell(name) {
 const tags = info(name).tags, td = h('td', {class: 'gx-tags-cell'});
 if (!tags.length) td.append(h('span', {class: 'gx-none', text: '—'}));
 for (const t of tags.slice(0, 4)) td.append(chip(t));
 if (tags.length > 4) td.append(h('span', {class: 'gx-more', text: '+' + (tags.length - 4), title: tags.slice(4).join(', ')}));
 return td;
}
function refreshFleet() { const s = $('af-search'); if (s) s.dispatchEvent(new Event('input')); }
function renderFilters() {
 const box = document.querySelector('#agents .af-controls');
 if (!box) return;
 let g = $('af-group'), t = $('af-tag');
 if (!g) {
  g = h('select', {id: 'af-group', 'aria-label': 'Filter by group', onchange: () => { pick.group = g.value; refreshFleet(); }});
  t = h('select', {id: 'af-tag', 'aria-label': 'Filter by tag', onchange: () => { pick.tag = t.value; refreshFleet(); }});
  $('af-filter').after(g, t);
 }
 const groups = S ? S.groups : [], tags = S ? S.tags : [];
 g.replaceChildren(h('option', {value: '', text: 'All groups'}), ...groups.map(x => h('option', {value: String(x.id), text: `${x.name} (${x.members.length})`})));
 t.replaceChildren(h('option', {value: '', text: 'All tags'}), ...tags.map(x => h('option', {value: x.name, text: `${x.name} (${x.count})`})));
 if (pick.group && !groups.some(x => String(x.id) === pick.group)) pick.group = '';
 if (pick.tag && !tags.some(x => x.name === pick.tag)) pick.tag = '';
 g.value = pick.group; t.value = pick.tag;
 g.hidden = !groups.length && !pick.group; t.hidden = !tags.length && !pick.tag;
}
function showInDevices(groupId) { pick.group = String(groupId); pick.tag = ''; renderFilters(); location.hash = '#agents'; refreshFleet(); }

// ------------------------------------------------------------ device page panel
function deviceName() { const m = /^#device\/([A-Za-z0-9][A-Za-z0-9-]{0,63})\//.exec(location.hash); return m ? m[1] : null; }
function fieldInput(f, value) {
 const id = 'gx-f-' + f.key;
 if (f.type === 'choice' || f.type === 'yesno') {
  const opts = f.type === 'yesno' ? [['yes', 'Yes'], ['no', 'No']] : f.choices.map(c => [c, c]);
  return h('select', {id, 'data-key': f.key}, h('option', {value: '', text: '—'}), ...opts.map(([v, l]) => { const o = h('option', {value: v, text: l}); if (v === value) o.selected = true; return o; }));
 }
 return h('input', {id, 'data-key': f.key, type: f.type === 'number' ? 'number' : f.type === 'date' ? 'date' : 'text', step: f.type === 'number' ? 'any' : null, maxlength: 500, value: value || ''});
}
function fieldValue(f, v) { return v === undefined || v === '' ? '—' : f.type === 'yesno' ? (v === 'yes' ? 'Yes' : 'No') : v; }
function renderDevice(force) {
 const name = deviceName(), summary = document.querySelector('#device [data-hd-panel="summary"]');
 if (!name || !summary) return;
 let box = $('hd-groups');
 if (!box) {
  box = h('article', {id: 'hd-groups', class: 'panel hd-panel gx-device'});
  const grid = summary.querySelector('.hd-summary-grid');
  if (grid) grid.after(box); else summary.append(box);
 }
 if (!S) { box.replaceChildren(h('h2', {text: 'Tags, groups & custom fields'}), h('p', {text: failed ? 'Groups and tags are unavailable right now.' : 'Loading…'})); return; }
 // Keep what someone is typing: a background refresh does not redraw an open form or a focused field.
 if (!force && deviceOpen === name && (box.querySelector('.gx-fieldform:not([hidden])') || (box.contains(document.activeElement) && document.activeElement.matches('input,select')))) return;
 deviceOpen = name;
 const d = info(name), admin = !ro(), msg = h('span', {class: 'gx-msg', role: 'status'});
 // Tags
 const tagRow = h('div', {class: 'gx-chips'});
 for (const t of d.tags) tagRow.append(chip(t, admin ? h('button', {type: 'button', class: 'gx-x', 'aria-label': 'Remove tag ' + t, title: 'Remove', 'data-hx-change': true, text: '×', onclick: () => act(msg, {action: 'tag_remove', tag: t, hosts: [name]})}) : null));
 if (!d.tags.length) tagRow.append(h('span', {class: 'gx-none', text: 'No tags'}));
 let tagForm = null;
 if (admin) {
  const inp = h('input', {type: 'text', list: 'gx-taglist', placeholder: 'Add a tag', maxlength: 32, 'aria-label': 'Tag name'});
  const add = () => { const v = inp.value.trim(); if (v) act(msg, {action: 'tag_add', tag: v, hosts: [name]}); };
  inp.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); add(); } });
  tagForm = h('div', {class: 'gx-inline', 'data-hx-change': true}, inp, h('datalist', {id: 'gx-taglist'}, ...S.tags.filter(t => !d.tags.includes(t.name)).map(t => h('option', {value: t.name}))), h('button', {type: 'button', class: 'button secondary', text: 'Add tag', onclick: add}));
 }
 // Groups
 const grpRow = h('div', {class: 'gx-chips'});
 for (const id of d.groups) {
  const g = groupById(id); if (!g) continue;
  grpRow.append(h('span', {class: 'gx-chip gx-group', title: g.kind === 'dynamic' ? 'Rule: ' + ruleText(g.rules) : 'Static group'},
   h('a', {href: '#groups', text: g.name, onclick: () => { editing = null; }}), g.kind === 'dynamic' ? h('small', {text: 'rule'}) : null,
   admin && g.kind === 'static' ? h('button', {type: 'button', class: 'gx-x', 'aria-label': 'Remove from ' + g.name, title: 'Remove from group', 'data-hx-change': true, text: '×', onclick: () => act(msg, {action: 'group_remove', id: g.id, hosts: [name]})}) : null));
 }
 if (!d.groups.length) grpRow.append(h('span', {class: 'gx-none', text: 'Not in any group'}));
 let grpForm = null;
 const statics = S.groups.filter(g => g.kind === 'static' && !g.members.includes(name) && !g.missing.includes(name));
 if (admin && statics.length) {
  const sel = h('select', {'aria-label': 'Static group'}, h('option', {value: '', text: 'Add to a static group…'}), ...statics.map(g => h('option', {value: String(g.id), text: g.name})));
  grpForm = h('div', {class: 'gx-inline', 'data-hx-change': true}, sel, h('button', {type: 'button', class: 'button secondary', text: 'Add', onclick: () => { if (sel.value) act(msg, {action: 'group_add', id: Number(sel.value), hosts: [name]}); }}));
 }
 // Custom fields
 let fieldsBox;
 if (!S.fields.length) fieldsBox = h('p', {class: 'gx-none'}, 'No custom fields yet. ', admin ? h('a', {href: '#groups', text: 'Add custom fields', 'data-hx-change': true}) : 'An administrator can add them under Groups & tags.');
 else {
  const dl = h('dl', {class: 'hd-info gx-fields'});
  for (const f of S.fields) dl.append(h('dt', {text: f.label}), h('dd', {text: fieldValue(f, d.fields[f.key])}));
  fieldsBox = h('div', {}, dl);
  if (admin) {
   const form = h('form', {class: 'gx-fieldform', hidden: true, 'data-hx-change': true});
   for (const f of S.fields) form.append(h('label', {for: 'gx-f-' + f.key, text: f.label}), fieldInput(f, d.fields[f.key]));
   const edit = h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'Edit custom fields', onclick: () => { form.hidden = false; dl.hidden = true; edit.hidden = true; form.querySelector('input,select')?.focus(); }});
   form.append(h('div', {class: 'gx-actions'}, h('button', {type: 'submit', class: 'button', text: 'Save'}), h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: () => renderDevice(true)})));
   form.addEventListener('submit', e => {
    e.preventDefault();
    const values = {};
    for (const x of form.querySelectorAll('[data-key]')) values[x.dataset.key] = x.value.trim();
    act(msg, {action: 'values_set', host: name, values}, () => renderDevice(true));
   });
   fieldsBox.append(form, edit);
  }
 }
 // HX CUSTOM FIELDS 1.1: the client's fields, filled in on Clients & sites
 const C = window.hxClients && window.hxClients.data, where = C && C.devices && C.devices[name];
 const cl = where && C.clients.find(x => x.id === where.client);
 if (cl && clientFields().length) {
  const dl = h('dl', {class: 'hd-info gx-fields'});
  for (const f of clientFields()) dl.append(h('dt', {text: f.label}), h('dd', {text: fieldValue(f, (cl.fields || {})[f.key])}));
  fieldsBox = h('div', {}, fieldsBox, h('h4', {class: 'gx-sub-head', text: 'From client ' + cl.name}), dl);
 }
 box.replaceChildren(
  h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Tags, groups & custom fields'}), h('p', {text: 'Groups decide where other features (patching, scripts) can be pointed. Rule-based groups update by themselves.'})), msg),
  h('div', {class: 'gx-device-grid'},
   h('section', {}, h('h3', {text: 'Tags'}), tagRow, tagForm),
   h('section', {}, h('h3', {text: 'Groups'}), grpRow, grpForm),
   h('section', {}, h('h3', {text: 'Custom fields'}), fieldsBox)));
}

// ------------------------------------------------------------ Groups & tags page
function condRow(c, onchange) {
 const fieldSel = h('select', {'aria-label': 'What to compare'},
  ...Object.entries(BASE_NAMES).map(([v, l]) => h('option', {value: v, text: l})),
  ...S.fields.map(f => h('option', {value: 'field:' + f.key, text: 'Custom field: ' + f.label})),
  ...clientFields().map(f => h('option', {value: 'client_field:' + f.key, text: 'Client field: ' + f.label})));
 fieldSel.value = c.field;
 const opSel = h('select', {'aria-label': 'Comparison'}), valBox = h('span', {class: 'gx-val'});
 const row = h('div', {class: 'gx-cond'}, fieldSel, opSel, valBox, h('button', {type: 'button', class: 'gx-x', title: 'Remove condition', 'aria-label': 'Remove condition', text: '×', onclick: () => { row.remove(); onchange(); }}));
 function fill(keepValue) {
  const f = fieldSel.value, base = f.startsWith('field:') ? 'field' : f.startsWith('client_field:') ? 'client_field' : f;
  const def = base === 'field' ? S.fields.find(x => 'field:' + x.key === f) : base === 'client_field' ? clientFields().find(x => 'client_field:' + x.key === f) : null;
  let ops = S.ops[base] || [];
  if (def && def.type !== 'number') ops = ops.filter(o => o !== 'gt' && o !== 'lt');
  if (def && (def.type === 'choice' || def.type === 'yesno')) ops = ops.filter(o => o !== 'contains');
  const oldOp = opSel.value || c.op;
  opSel.replaceChildren(...ops.map(o => h('option', {value: o, text: OP_NAMES[o] || o})));
  opSel.value = ops.includes(oldOp) ? oldOp : ops[0];
  const old = keepValue ? c.value : (valBox.firstChild && valBox.firstChild.value) || '';
  let input;
  if (opSel.value === 'empty' || opSel.value === 'not_empty') input = null;
  else if (base === 'platform') input = h('select', {}, ...Object.entries(PLATFORMS).map(([v, l]) => h('option', {value: v, text: l})));
  else if (base === 'tag') input = h('select', {}, ...S.tags.map(t => h('option', {value: t.name, text: t.name})));
  else if (def && (def.type === 'choice' || def.type === 'yesno')) input = h('select', {}, ...(def.type === 'yesno' ? [['yes', 'Yes'], ['no', 'No']] : def.choices.map(x => [x, x])).map(([v, l]) => h('option', {value: v, text: l})));
  else input = h('input', {type: def && def.type === 'number' ? 'number' : def && def.type === 'date' ? 'date' : 'text', step: def && def.type === 'number' ? 'any' : null, maxlength: 120,
   placeholder: base === 'name' ? 'FS* or DC0?' : base === 'os' ? 'Windows Server 2022, Debian 13…' : ''});
  valBox.replaceChildren(...(input ? [input] : []));
  if (input) { if (old) input.value = old; input.addEventListener('input', onchange); input.addEventListener('change', onchange); }
  if (base === 'tag' && !S.tags.length) valBox.replaceChildren(h('span', {class: 'gx-none', text: 'Create a tag first'}));
 }
 fieldSel.addEventListener('change', () => { fill(false); onchange(); });
 opSel.addEventListener('change', () => { c.op = opSel.value; fill(false); onchange(); });
 fill(true);
 row.read = () => { const v = valBox.querySelector('input,select'); return {field: fieldSel.value, op: opSel.value, value: v ? v.value.trim() : ''}; };
 return row;
}
function editor(g) {
 const msg = h('span', {class: 'gx-msg', role: 'status'});
 const name = h('input', {id: 'gx-name', type: 'text', maxlength: 48, required: true, value: g.name || '', placeholder: 'Domain controllers'});
 const desc = h('input', {id: 'gx-desc', type: 'text', maxlength: 200, value: g.description || '', placeholder: 'Optional'});
 const kind = h('select', {id: 'gx-kind'}, h('option', {value: 'dynamic', text: 'Rule-based (dynamic): devices that match the rules'}), h('option', {value: 'static', text: 'Static: devices you pick'}));
 kind.value = g.kind || 'dynamic';
 // Dynamic
 const matchSel = h('select', {'aria-label': 'Match'}, h('option', {value: 'all', text: 'all'}), h('option', {value: 'any', text: 'any'}));
 matchSel.value = (g.rules && g.rules.match) || 'all';
 const conds = h('div', {class: 'gx-conds'}), preview = h('div', {class: 'gx-preview', role: 'status'});
 const rules = () => ({match: matchSel.value, conditions: [...conds.children].map(r => r.read())});
 const schedule = () => { clearTimeout(previewTimer); previewTimer = setTimeout(runPreview, 350); };
 async function runPreview() {
  const seq = ++previewSeq, r = rules();
  if (!r.conditions.length) { preview.replaceChildren(h('span', {class: 'gx-none', text: 'Add a condition to see which devices match.'})); return; }
  try {
   const res = await fetch('/api/groups/preview?' + new URLSearchParams({rules: JSON.stringify(r)}), {cache: 'no-store', credentials: 'same-origin'});
   const j = await res.json();
   if (seq !== previewSeq) return;
   if (!res.ok) { preview.replaceChildren(h('span', {class: 'gx-err', text: j.error || 'Check the conditions'})); return; }
   preview.replaceChildren(h('strong', {text: `${j.members.length} matching device${j.members.length === 1 ? '' : 's'} now: `}), j.members.length ? j.members.slice(0, 60).join(', ') + (j.members.length > 60 ? ' …' : '') : 'none');
  } catch (e) { if (seq === previewSeq) preview.replaceChildren(h('span', {class: 'gx-err', text: 'Preview unavailable'})); }
 }
 matchSel.addEventListener('change', schedule);
 for (const c of (g.rules && g.rules.conditions) || [{field: 'platform', op: 'is', value: 'windows'}]) conds.append(condRow({...c}, schedule));
 const dyn = h('div', {class: 'gx-dyn'},
  h('p', {class: 'gx-line'}, 'Devices that match ', matchSel, ' of these conditions. Name patterns use * and ? and ignore case.'),
  conds, h('button', {type: 'button', class: 'button secondary', text: 'Add condition', onclick: () => { conds.append(condRow({field: 'name', op: 'matches', value: ''}, schedule)); schedule(); }}), preview);
 // Static
 const chosen = new Set([...(g.members || []), ...(g.missing || [])]);
 const search = h('input', {type: 'search', placeholder: 'Search devices', 'aria-label': 'Search devices'});
 const list = h('div', {class: 'gx-picklist'}), count = h('span', {class: 'gx-count'});
 const all = [...new Set([...S.known, ...chosen])].sort();
 function drawList() {
  const q = search.value.trim().toLowerCase();
  list.replaceChildren(...all.filter(n => n.toLowerCase().includes(q)).map(n => {
   const cb = h('input', {type: 'checkbox', value: n}); cb.checked = chosen.has(n);
   cb.addEventListener('change', () => { cb.checked ? chosen.add(n) : chosen.delete(n); count.textContent = chosen.size + ' selected'; });
   return h('label', {class: 'gx-pick'}, cb, n, S.known.includes(n) ? null : h('small', {text: ' (not in the fleet)'}));
  }));
  if (!all.length) list.append(h('span', {class: 'gx-none', text: 'No devices yet.'}));
  count.textContent = chosen.size + ' selected';
 }
 search.addEventListener('input', drawList); drawList();
 const stat = h('div', {class: 'gx-static'}, h('div', {class: 'gx-inline'}, search, count), list);
 const sync = () => { dyn.hidden = kind.value !== 'dynamic'; stat.hidden = kind.value !== 'static'; if (!dyn.hidden) schedule(); };
 kind.addEventListener('change', sync); sync();
 const form = h('form', {class: 'panel gx-editor', 'data-hx-change': true},
  h('h2', {text: g.id ? 'Change group ' + g.name : 'New group'}),
  h('div', {class: 'gx-grid2'}, h('label', {for: 'gx-name', text: 'Name'}), name, h('label', {for: 'gx-desc', text: 'Description'}), desc, h('label', {for: 'gx-kind', text: 'Type'}), kind),
  dyn, stat,
  h('div', {class: 'gx-actions'}, h('button', {type: 'submit', class: 'button', text: g.id ? 'Save group' : 'Create group'}), h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: () => { editing = null; renderPage(true); }}), msg));
 form.addEventListener('submit', e => {
  e.preventDefault();
  const body = {action: 'group_save', name: name.value, description: desc.value, kind: kind.value};
  if (g.id) body.id = g.id;
  if (kind.value === 'dynamic') body.rules = rules(); else body.members = [...chosen];
  act(msg, body, () => { editing = null; renderPage(true); });
 });
 return form;
}
function groupsPanel(admin) {
 const msg = h('span', {class: 'gx-msg', role: 'status'});
 const rows = S.groups.map(g => {
  const members = h('details', {class: 'gx-members'}, h('summary', {text: `${g.members.length} device${g.members.length === 1 ? '' : 's'}`}),
   h('div', {class: 'gx-chips'}, ...g.members.map(n => h('a', {class: 'gx-chip gx-dev', href: '#device/' + n + '/agents', text: n})), g.missing.length ? h('span', {class: 'gx-none', text: 'Not in the fleet any more: ' + g.missing.join(', ')}) : null));
  return h('tr', {},
   h('td', {}, h('strong', {text: g.name}), g.description ? h('small', {class: 'gx-sub', text: g.description}) : null),
   h('td', {}, h('span', {class: 'gx-kind gx-k-' + g.kind, text: g.kind === 'dynamic' ? 'Rule-based' : 'Static'})),
   h('td', {class: 'gx-rule', text: g.kind === 'dynamic' ? ruleText(g.rules) : 'Picked by hand'}),
   h('td', {}, members),
   h('td', {class: 'gx-rowact'}, h('button', {type: 'button', class: 'button secondary', text: 'Show in All devices', onclick: () => showInDevices(g.id)}),
    admin ? h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'Change', onclick: () => { editing = g.id; renderPage(true); $('gx-root').scrollIntoView({behavior: 'smooth'}); }}) : null,
    admin ? confirmButton('Delete', () => act(msg, {action: 'group_delete', id: g.id})) : null));
 });
 return h('article', {class: 'panel gx-panel'},
  h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Device groups'}), h('p', {text: 'Static groups hold the devices you pick. Rule-based groups follow platform, operating system, name pattern, tag or custom field, and change as devices do.'})),
   h('div', {class: 'gx-inline'}, msg, admin ? h('button', {type: 'button', class: 'button', 'data-hx-change': true, text: 'New group', onclick: () => { editing = 'new'; renderPage(true); }}) : null)),
  rows.length ? h('div', {class: 'gx-tablewrap'}, h('table', {class: 'gx-table'}, h('thead', {}, h('tr', {}, ...['Group', 'Type', 'Rule', 'Members', ''].map(x => h('th', {text: x})))), h('tbody', {}, ...rows)))
   : h('p', {class: 'gx-none', text: admin ? 'No groups yet. New group makes one.' : 'No groups yet.'}));
}
function tagsPanel(admin) {
 const msg = h('span', {class: 'gx-msg', role: 'status'});
 const colorSel = value => h('select', {'aria-label': 'Colour'}, ...S.colors.map(c => { const o = h('option', {value: c, text: c[0].toUpperCase() + c.slice(1)}); if (c === value) o.selected = true; return o; }));
 const rows = S.tags.map(t => {
  const nameIn = h('input', {type: 'text', value: t.name, maxlength: 32, 'aria-label': 'Tag name'}), col = colorSel(t.color);
  const edit = !admin ? null : h('div', {class: 'gx-inline gx-tagedit', hidden: true, 'data-hx-change': true}, nameIn, col,
   h('button', {type: 'button', class: 'button', text: 'Save', onclick: () => act(msg, {action: 'tag_save', old: t.name, name: nameIn.value, color: col.value})}));
  return h('tr', {},
   h('td', {}, chip(t.name), edit),
   h('td', {class: 'gx-nowrap'}, `${t.count} device${t.count === 1 ? '' : 's'}`, ' ', t.count ? h('a', {href: '#agents', text: 'show', onclick: () => { pick.tag = t.name; pick.group = ''; renderFilters(); setTimeout(refreshFleet); }}) : null),
   admin ? h('td', {class: 'gx-rowact', 'data-hx-change': true},
    h('button', {type: 'button', class: 'button secondary', text: 'Change', onclick: () => { edit.hidden = !edit.hidden; if (!edit.hidden) nameIn.focus(); }}),
    confirmButton('Delete', () => act(msg, {action: 'tag_delete', name: t.name}))) : null);
 });
 let form = null;
 if (admin) {
  const nameIn = h('input', {type: 'text', maxlength: 32, placeholder: 'New tag, e.g. Production', 'aria-label': 'New tag name'}), col = colorSel('blue');
  form = h('form', {class: 'gx-inline', 'data-hx-change': true}, nameIn, col, h('button', {type: 'submit', class: 'button', text: 'Create tag'}));
  form.addEventListener('submit', e => { e.preventDefault(); act(msg, {action: 'tag_save', name: nameIn.value, color: col.value}); });
 }
 return h('article', {class: 'panel gx-panel'},
  h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Tags'}), h('p', {text: 'Tags go on a device from its page. A tag typed there is created on first use.'})), msg),
  form,
  rows.length ? h('table', {class: 'gx-table'}, h('tbody', {}, ...rows)) : h('p', {class: 'gx-none', text: 'No tags yet.'}));
}
function fieldsPanel(admin) {
 const msg = h('span', {class: 'gx-msg', role: 'status'});
 const rows = [...S.fields, ...clientFields()].map(f => h('tr', {},
  h('td', {}, h('strong', {text: f.label}), h('small', {class: 'gx-sub', text: (f.scope === 'client' ? 'HX_CLIENT_FIELD_' : 'HX_FIELD_') + f.key})),
  h('td', {}, f.scope === 'client' ? 'Per client' : 'Per device', f.scripts_write ? h('small', {class: 'gx-sub', text: 'Scripts may write'}) : null),
  h('td', {text: TYPE_NAMES[f.type] || f.type}),
  h('td', {class: 'gx-rule', text: f.type === 'choice' ? f.choices.join(', ') : ''}),
  admin ? h('td', {class: 'gx-rowact', 'data-hx-change': true},
   h('button', {type: 'button', class: 'button secondary', text: 'Change', onclick: () => fill(f)}),
   confirmButton('Delete', () => act(msg, {action: 'field_delete', key: f.key}))) : null));
 let form = null, fill = () => {};
 if (admin) {
  const label = h('input', {type: 'text', maxlength: 48, placeholder: 'Field name, e.g. Site', 'aria-label': 'Field name'});
  const key = h('input', {type: 'text', maxlength: 32, placeholder: 'Key, e.g. site', pattern: '[a-z][a-z0-9_]*', 'aria-label': 'Field key', title: 'Lower-case letters, digits and _; other features use it to read the value'});
  const type = h('select', {'aria-label': 'Field type'}, ...Object.entries(TYPE_NAMES).map(([v, l]) => h('option', {value: v, text: l})));
  const choices = h('input', {type: 'text', placeholder: 'Main office, Branch', 'aria-label': 'Choices, separated by commas', hidden: true});
  const scope = h('select', {'aria-label': 'Field for', title: 'A device field holds one value per device; a client field one value per client'},
   h('option', {value: 'device', text: 'Per device'}), h('option', {value: 'client', text: 'Per client'}));
  const write = h('input', {type: 'checkbox', 'aria-label': 'Scripts may write this field'});
  const writeLabel = h('label', {class: 'gx-check', title: 'Script Library scripts may set this field by printing HX_FIELD key=value'}, write, ' Scripts may write');
  let auto = true, existing = false;
  const submit = h('button', {type: 'submit', class: 'button', text: 'Add field'});
  label.addEventListener('input', () => { if (auto && !existing) key.value = label.value.toLowerCase().replace(/[^a-z0-9]+/g, '_').replace(/^[^a-z]+|_+$/g, '').slice(0, 32); });
  key.addEventListener('input', () => { auto = false; });
  type.addEventListener('change', () => { choices.hidden = type.value !== 'choice'; });
  fill = f => { existing = true; label.value = f.label; key.value = f.key; key.readOnly = true; type.value = f.type; type.disabled = true; scope.value = f.scope || 'device'; scope.disabled = true; write.checked = !!f.scripts_write; choices.value = f.choices.join(', '); choices.hidden = f.type !== 'choice'; submit.textContent = 'Save field'; label.focus(); };
  form = h('form', {class: 'gx-inline gx-fieldnew', 'data-hx-change': true}, label, key, scope, type, choices, writeLabel, submit,
   h('button', {type: 'button', class: 'button secondary', text: 'Clear', onclick: () => { existing = false; auto = true; key.readOnly = false; type.disabled = false; scope.disabled = false; form.reset(); choices.hidden = true; submit.textContent = 'Add field'; }}));
  form.addEventListener('submit', e => {
   e.preventDefault();
   act(msg, {action: 'field_save', key: key.value.trim(), label: label.value, type: type.value, scope: scope.value, scripts_write: write.checked,
    choices: type.value === 'choice' ? choices.value.split(',').map(x => x.trim()).filter(Boolean) : []});
  });
 }
 return h('article', {class: 'panel gx-panel'},
  h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Custom fields'}), h('p', {text: 'Your own details per device (owner, warranty end, rack position) or per client (contract tier, backup window). Fill device fields in on each device page and client fields on Clients & sites. Rule-based groups, scripts and the Custom fields report use them.'})), msg),
  form,
  rows.length ? h('table', {class: 'gx-table'}, h('tbody', {}, ...rows)) : h('p', {class: 'gx-none', text: 'No custom fields yet.'}));
}
function changesPanel() {
 if (!S.changes.length) return null;
 return h('details', {class: 'panel gx-panel gx-changes'}, h('summary', {text: 'Recent changes'}),
  h('ul', {}, ...S.changes.map(c => h('li', {}, h('time', {text: new Date(c.ts * 1000).toLocaleString()}), ' ', h('span', {text: c.actor.split(' @ ')[0]}), ': ', c.summary))));
}
function renderPage(force) {
 const root = $('gx-root'), live = $('gx-live');
 if (!root) return;
 if (live) { live.textContent = !S ? (failed ? 'Unavailable' : 'Loading…') : ro() ? 'Read-only view' : `${S.groups.length} groups · ${S.tags.length} tags`; live.className = 'af-tag ' + (S ? 'af-good' : failed ? 'af-warn' : ''); }
 if (!S) { root.replaceChildren(h('div', {class: 'empty', text: failed ? 'Groups and tags are unavailable. Check hyperx-rmm-ops.service.' : 'Loading…'})); return; }
 if (!force && editing !== null && root.querySelector('.gx-editor')) return; // a background refresh leaves an open editor alone
 const admin = !ro();
 const ed = admin && editing !== null ? editor(editing === 'new' ? {} : groupById(editing) || {}) : null;
 root.replaceChildren(...[ed, groupsPanel(admin), h('div', {class: 'gx-two'}, tagsPanel(admin), fieldsPanel(admin)), changesPanel()].filter(Boolean));
}

function renderAll() {
 renderFilters();
 if (location.hash === '#groups') renderPage();
 if (deviceName()) renderDevice();
 refreshFleet();
}
function onRoute() {
 if (location.hash === '#groups') { renderPage(true); load(); }
 else if (deviceName()) { renderDevice(true); load(); }
 else if (/^#agents/.test(location.hash)) { renderFilters(); load(); }
}
window.hxGroups = {match, cell, get data() { return S; }, reload: load};
function init() {
 window.addEventListener('hashchange', onRoute);
 window.addEventListener('hx-clients', () => { if (deviceName()) renderDevice(); }); // HX CUSTOM FIELDS 1.1: client fields on the device page
 window.addEventListener('hx-role', () => { if (deviceName()) renderDevice(true); if (location.hash === '#groups') renderPage(true); renderFilters(); });
 document.addEventListener('visibilitychange', () => { if (!document.hidden) load(); });
 setInterval(() => { if (!document.hidden && (location.hash === '#groups' || /^#agents/.test(location.hash) || deviceName())) load(); }, 30000);
 load();
 onRoute();
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
