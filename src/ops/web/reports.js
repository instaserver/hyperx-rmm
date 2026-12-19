/* HX REPORTS 1.0: Reports (#reports). HX CLIENT REPORTS 1.0: client report schedules (every client gets its own
 * report), report branding (company, logo, accent colour, cover note, footer) and each client's report contacts.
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
let brandRole = null;
let building = null, buildBox = null, buildKey = '';   // HX REPORT BUILDER 1.0: the custom report being edited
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
const EACH = 'each_client';
const groupSelect = (value, id, each) => h('select', {id, 'aria-label': 'Devices'},
 h('option', {value: '', text: 'All devices'}),
 each ? h('option', {value: EACH, text: 'Each client: its own report', selected: value === EACH}) : null,   // HX CLIENT REPORTS 1.0
 ...(S.clients || []).map(c => { const o = h('option', {value: 'client:' + c.id, text: `Client: ${c.name} (${c.count})`}); if (value === 'client:' + c.id) o.selected = true; return o; }),   // HX CLIENTS 1.0
 ...(S.groups || []).map(g => { const o = h('option', {value: String(g.id), text: `${g.name} (${g.count})`}); if (value === g.id) o.selected = true; return o; }));
const kindBoxes = (chosen, name) => h('div', {class: 'rp-kinds'}, ...S.kinds.map(k =>
 h('label', {class: 'rp-check'}, h('input', {type: 'checkbox', name, value: k.key, checked: chosen.includes(k.key)}), ' ' + k.title)));
const picked = (root, name) => [...root.querySelectorAll(`input[name="${name}"]:checked`)].map(x => x.value);

// ------------------------------------------------------------ download now (everyone)
function downloadPanel() {
 const box = h('section', {class: 'panel rp-panel'});
 const kinds = kindBoxes(S.kinds.filter(k => !k.custom).map(k => k.key), 'rp-now-kind');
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
 const client = s.per_client || s.preset === 'client';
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
 const hint = h('small', {class: 'muted'});
 const syncHint = () => {
  hint.textContent = form.querySelector('#rp-ed-group')?.value === EACH
   ? `Each client's report goes to its report contacts (Client report contacts, below) and to up to ${S.max_contacts || 10} addresses here, for example your own team. With neither, it goes to the E-mail channel recipients.`
   : 'Up to 20 addresses. Leave empty to use the recipients of the E-mail channel (Administration › Notifications), which also sends these reports.';
 };
 form.addEventListener('change', e => { if (e.target.id === 'rp-ed-group') syncHint(); });
 form.append(
  h('h2', {text: isNew ? (client ? 'New client report' : 'New report schedule') : 'Change “' + s.name + '”'}),
  h('div', {class: 'rp-grid'},
   h('label', {}, h('span', {text: 'Name'}), name),
   h('label', {}, h('span', {text: 'Devices'}), groupSelect(client ? EACH : s.client_id ? 'client:' + s.client_id : s.group_id ?? null, 'rp-ed-group', true)),
   h('div', {class: 'rp-field'}, h('span', {text: 'When'}), h('div', {class: 'rp-row'}, freq, weekday, monthday, at)),
   h('div', {class: 'rp-field'}, h('span', {text: 'Format'}), h('div', {class: 'rp-row'}, h('label', {class: 'rp-check'}, pdf, ' PDF'), h('label', {class: 'rp-check'}, csv, ' CSV')))),
  h('div', {class: 'rp-field'}, h('span', {text: 'Reports'}), kindBoxes(s.kinds || ['patch'], 'rp-ed-kind')),
  h('label', {class: 'rp-field'}, h('span', {text: 'Recipients'}), to, hint),
  h('label', {class: 'rp-check'}, on, ' Send on schedule'),
  h('div', {class: 'rp-row'},
   h('button', {type: 'submit', class: 'button', text: isNew ? 'Add schedule' : 'Save schedule'}),
   h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: () => { editing = null; render(true); }}), msg));
 syncHint();
 form.addEventListener('submit', e => {
  e.preventDefault();
  const formats = [pdf.checked && 'pdf', csv.checked && 'csv'].filter(Boolean);
  const g = form.querySelector('#rp-ed-group').value;
  act(msg, {action: 'save', id: s.id ?? null, schedule: {name: name.value, kinds: picked(form, 'rp-ed-kind'), formats, frequency: freq.value,
   weekday: +weekday.value, monthday: +monthday.value, at: at.value, group: g ? (g.startsWith('client:') || g === EACH ? g : +g) : null, recipients: to.value, enabled: on.checked}},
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
  admin ? h('div', {class: 'rp-row', 'data-hx-change': true},
   h('button', {type: 'button', class: 'button', text: 'New client report', title: 'A monthly PDF for every client: health, patching, backups and tickets', onclick: () => { editing = 'client'; render(true); }}),
   h('button', {type: 'button', class: 'button secondary', text: 'New schedule', onclick: () => { editing = 'new'; render(true); }})) : null);
 box.append(head);
 if (!S.schedules.length) {
  box.append(h('p', {class: 'muted', text: admin ? 'No schedules yet. Add a client report to send every client a branded monthly PDF, or a schedule to e-mail reports to your team every week or month.' : 'No schedules yet.'}));
  return box;
 }
 const rows = S.schedules.map(s => {
  const msg = h('span', {class: 'rp-msg', role: 'status'});
  return h('tr', {class: s.enabled ? '' : 'rp-off'},
   h('td', {}, h('strong', {text: s.name}), s.enabled ? null : h('span', {class: 'rp-pill', text: 'Paused'}),
    h('div', {class: 'rp-sub', text: (s.per_client ? 'Each client: its own report' : s.client_id ? 'Client: ' + (s.group_name || '#' + s.client_id) : s.group_id ? (groupName(s.group_id) || s.group_name || 'Deleted group') : 'All devices') + ' · ' + s.formats.map(f => f.toUpperCase()).join(' + ')})),
   h('td', {text: s.kinds.map(kindTitle).join(', ')}),
   h('td', {}, cadence(s), h('div', {class: 'rp-sub', text: s.enabled ? 'Next: ' + (s.next_run ? when(s.next_run) : 'worked out within a minute') : 'Paused'})),
   h('td', {class: 'rp-to', text: s.per_client ? 'Each client\'s report contacts' + (s.recipients.length ? ', and ' + s.recipients.join(', ') : '') : s.recipients.length ? s.recipients.join(', ') : 'E-mail channel recipients'}),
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

// ------------------------------------------------------------ HX CLIENT REPORTS 1.0: branding and client contacts
let logoChange = 'keep', logoNote = '';
async function readLogo(file, canvas) {
 // The picture becomes a JPEG of at most 900 x 300 on white (the cover page is white), drawn here as the preview.
 // createImageBitmap reads the file without an <img>, which the dashboard's content policy would refuse for data URLs.
 if (!/^image\/(png|jpeg|webp|gif)$/.test(file.type)) throw Error('Choose a PNG, JPEG, WebP or GIF picture');
 if (file.size > 8 * 1024 * 1024) throw Error('The picture is larger than 8 MB');
 const bmp = await createImageBitmap(file);
 const k = Math.min(1, 900 / bmp.width, 300 / bmp.height);
 canvas.width = Math.max(1, Math.round(bmp.width * k)); canvas.height = Math.max(1, Math.round(bmp.height * k));
 const g = canvas.getContext('2d'); g.fillStyle = '#fff'; g.fillRect(0, 0, canvas.width, canvas.height); g.drawImage(bmp, 0, 0, canvas.width, canvas.height);
 canvas.hidden = false;
 for (const q of [0.9, 0.8, 0.65]) { const url = canvas.toDataURL('image/jpeg', q); if (url.length < 380000) return url; }
 throw Error('The picture is too detailed; choose a smaller logo');
}
function brandingPanel(admin) {
 const b = S.branding || {};
 const box = h('form', {class: 'panel rp-panel rp-brand'});
 box.append(h('h2', {text: 'Report branding'}),
  h('p', {class: 'muted', text: 'With a company name or a logo, every PDF opens with a cover page in your name: the logo, who the report is for, the period and the headline figures. Client reports use it, and so do downloads.'}));
 if (!admin) {
  box.append(h('div', {class: 'rp-grid'},
   h('div', {class: 'rp-field'}, h('span', {text: 'Company'}), b.company || 'Not set'),
   h('div', {class: 'rp-field'}, h('span', {text: 'Logo'}), b.has_logo ? h('img', {class: 'rp-logo', src: '/api/reports/logo?v=' + (b.updated || 0), alt: 'Report logo'}) : 'None'),
   h('div', {class: 'rp-field'}, h('span', {text: 'Footer'}), b.footer || 'Not set')));
  return box;
 }
 const company = h('input', {type: 'text', maxlength: 80, value: b.company || '', placeholder: 'Example IT Services', 'aria-label': 'Company name'});
 const accent = h('input', {type: 'color', value: b.accent || '#08526f', 'aria-label': 'Accent colour'});
 const footer = h('input', {type: 'text', maxlength: 160, value: b.footer || '', placeholder: 'Example IT Services · support@example.com · +1 555 0100', 'aria-label': 'Footer'});
 const note = h('textarea', {rows: 2, maxlength: 400, placeholder: 'Shown at the bottom of the cover page. Leave empty for a standard note.', 'aria-label': 'Cover note'});
 note.value = b.note || '';
 const canvas = h('canvas', {class: 'rp-logo', hidden: true, 'aria-label': 'New logo preview'});
 const current = b.has_logo && logoChange === 'keep' ? h('img', {class: 'rp-logo', src: '/api/reports/logo?v=' + (b.updated || 0), alt: 'Current logo'}) : null;
 const file = h('input', {type: 'file', accept: 'image/png,image/jpeg,image/webp,image/gif', 'aria-label': 'Logo file'});
 const msg = h('span', {class: 'rp-msg', role: 'status', text: logoNote});
 logoNote = '';
 file.addEventListener('change', async () => {
  if (!file.files[0]) return;
  try { logoChange = await readLogo(file.files[0], canvas); if (current) current.hidden = true; msg.textContent = 'New logo ready: save to use it.'; msg.className = 'rp-msg'; }
  catch (e) { msg.textContent = e.message; msg.className = 'rp-msg rp-err'; }
 });
 const remove = b.has_logo ? h('button', {type: 'button', class: 'button secondary', text: 'Remove logo', onclick: () => {
  logoChange = null; if (current) current.hidden = true; canvas.hidden = true; msg.textContent = 'The logo goes when you save.'; msg.className = 'rp-msg';
 }}) : null;
 box.setAttribute('data-hx-change', '');
 box.append(h('div', {class: 'rp-grid'},
   h('label', {}, h('span', {text: 'Company name'}), company),
   h('label', {}, h('span', {text: 'Accent colour'}), accent),
   h('label', {}, h('span', {text: 'Footer'}), footer)),
  h('div', {class: 'rp-field'}, h('span', {text: 'Logo'}), h('div', {class: 'rp-row'}, current, canvas, file, remove),
   h('small', {class: 'muted', text: 'PNG, JPEG, WebP or GIF. It is placed on white at the top of the cover page.'})),
  h('label', {class: 'rp-field'}, h('span', {text: 'Cover note'}), note),
  h('div', {class: 'rp-row'}, h('button', {type: 'submit', class: 'button', text: 'Save branding'}),
   h('a', {class: 'button secondary', href: '/api/reports/download?' + new URLSearchParams({kinds: (S.client_kinds || ['health']).join(','), format: 'pdf', group: '', frequency: 'monthly'}), download: '', text: 'Download a sample PDF'}), msg));
 box.addEventListener('submit', e => {
  e.preventDefault();
  act(msg, {action: 'branding_save', branding: {company: company.value, accent: accent.value, footer: footer.value, note: note.value, logo: logoChange}},
   () => { logoChange = 'keep'; logoNote = 'Branding saved.'; brandDirty = true; });
 });
 return box;
}
function contactsPanel(admin) {
 const list = S.client_list || [];
 const box = h('section', {class: 'panel rp-panel'}, h('h2', {text: 'Client report contacts'}),
  h('p', {class: 'muted', text: `Who receives each client's report from a client report schedule: up to ${S.max_contacts || 10} addresses per client. Clients without devices get no report.`}));
 if (!list.length) { box.append(h('p', {class: 'muted', text: 'No clients yet. Add them under Devices › Clients & sites.'})); return box; }
 box.append(h('div', {class: 'tablewrap'}, h('table', {class: 'rp-table'},
  h('thead', {}, h('tr', {}, ...['Client', 'Devices', 'Report contacts', admin ? '' : null].filter(x => x !== null).map(t => h('th', {text: t})))),
  h('tbody', {}, ...list.map(c => {
   if (!admin) return h('tr', {}, h('td', {text: c.name}), h('td', {text: String(c.count)}), h('td', {class: 'rp-to', text: c.contacts.join(', ') || 'None'}));
   const to = h('input', {type: 'text', value: c.contacts.join(', '), placeholder: 'it-contact@example.com', spellcheck: 'false', 'aria-label': 'Report contacts of ' + c.name, class: 'rp-contacts'});
   const msg = h('span', {class: 'rp-msg', role: 'status'});
   return h('tr', {}, h('td', {text: c.name}), h('td', {text: String(c.count)}), h('td', {}, to),
    h('td', {class: 'rp-actions', 'data-hx-change': true}, h('button', {type: 'button', class: 'button secondary', text: 'Save',
     onclick: () => act(msg, {action: 'contacts_save', client: 'client:' + c.id, recipients: to.value}, () => { contactsDirty = true; })}), msg));
  })))));
 return box;
}
let brandPanel = null, brandDirty = true, contactsBox = null, contactsDirty = true, contactsKey = '';

// ------------------------------------------------------------ HX REPORT BUILDER 1.0: custom reports
// One row per device, with the columns, filters and sort order chosen here. A saved custom report can be downloaded
// above and added to any schedule like the built-in reports.
function builderPanel(admin) {
 const box = h('section', {class: 'panel rp-panel rp-builder'});
 const list = S.custom || [];
 const colName = k => ((S.columns || []).find(c => c.key === k) || {}).label || k;
 const opName = o => (S.ops || {})[o] || o;
 const rows = list.map(r => h('tr', {},
  h('td', {}, h('b', {text: r.name})),
  h('td', {text: r.columns.map(colName).join(', ')}),
  h('td', {text: r.filters.length ? r.filters.map(f => `${colName(f.column)} ${opName(f.op)}${f.value ? ' "' + f.value + '"' : ''}`).join('; ') : 'Every device'}),
  h('td', {class: 'rp-actions'},
   h('a', {class: 'button secondary', href: '/api/reports/download?' + new URLSearchParams({kinds: 'custom:' + r.id, format: 'pdf', group: '', frequency: 'weekly'}), download: '', text: 'PDF'}),
   h('a', {class: 'button secondary', href: '/api/reports/download?' + new URLSearchParams({kinds: 'custom:' + r.id, format: 'csv', group: '', frequency: 'weekly'}), download: '', text: 'CSV'}),
   admin ? h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'Edit', onclick: () => { building = JSON.parse(JSON.stringify(r)); buildBox = null; render(true); }}) : null,
   admin ? confirmButton('Delete', () => act(msg, {action: 'custom_delete', id: r.id})) : null)));
 const msg = h('span', {class: 'rp-msg', role: 'status'});
 box.append(h('h2', {text: 'Report builder'}),
  h('p', {class: 'muted', text: 'Make your own device report: pick the columns, filter the devices and choose the order. Saved reports appear under Download a report now and in schedules.'}),
  list.length ? h('div', {class: 'tablewrap'}, h('table', {class: 'rp-table'}, h('thead', {}, h('tr', {}, ...['Report', 'Columns', 'Filters', ''].map(x => h('th', {text: x})))), h('tbody', {}, ...rows)))
   : h('p', {class: 'muted', text: 'No custom reports yet.'}),
  admin && building === null ? h('div', {class: 'rp-row'}, h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'New custom report',
   onclick: () => { building = {name: '', columns: ['device', 'client', 'os'], filters: [], sort: 'device', descending: false}; buildBox = null; render(true); }}), msg) : msg);
 if (admin && building !== null) box.append(builderForm(box));
 return box;
}
function builderForm(box) {
 const b = building, cols = S.columns || [];
 const form = h('form', {class: 'rp-editor rp-build', 'data-hx-change': true});
 const dirty = () => { box.dataset.dirty = '1'; };
 form.addEventListener('input', dirty); form.addEventListener('change', dirty);
 const name = h('input', {type: 'text', maxlength: 80, value: b.name, placeholder: 'For example Warranty ending this year', required: true, 'aria-label': 'Report name'});
 const colBoxes = h('div', {class: 'rp-kinds'}, ...cols.map(c => h('label', {class: 'rp-check'},
  h('input', {type: 'checkbox', name: 'rp-col', value: c.key, checked: b.columns.includes(c.key), disabled: c.key === 'device'}), ' ' + c.label)));
 const sort = h('select', {'aria-label': 'Sort by'});
 const desc = h('input', {type: 'checkbox', checked: !!b.descending});
 const chosen = () => ['device', ...picked(form, 'rp-col').filter(k => k !== 'device')];
 const syncSort = () => { const v = sort.value || b.sort; sort.replaceChildren(...chosen().map(k => h('option', {value: k, text: (cols.find(c => c.key === k) || {}).label || k}))); sort.value = chosen().includes(v) ? v : 'device'; };
 colBoxes.addEventListener('change', syncSort);
 const filters = h('div', {class: 'rp-filters'});
 const filterRow = f => {
  const col = h('select', {'aria-label': 'Filter column'}, ...cols.map(c => h('option', {value: c.key, text: c.label})));
  col.value = f.column || 'os';
  const op = h('select', {'aria-label': 'Condition'}, ...Object.entries(S.ops || {}).map(([k, v]) => h('option', {value: k, text: v})));
  op.value = f.op || 'contains';
  const val = h('input', {type: 'text', maxlength: 200, value: f.value || '', 'aria-label': 'Value', placeholder: 'Value'});
  const kindOf = () => (cols.find(c => c.key === col.value) || {}).kind;
  const sync = () => { val.hidden = op.value === 'empty' || op.value === 'not_empty'; val.placeholder = kindOf() === 'date' ? '2026-12-31' : kindOf() === 'number' ? 'A number' : 'Value'; };
  col.addEventListener('change', sync); op.addEventListener('change', sync); sync();
  const row = h('div', {class: 'rp-row rp-filter'}, col, op, val, h('button', {type: 'button', class: 'button secondary', text: 'Remove', onclick: () => { row.remove(); dirty(); }}));
  row.read = () => ({column: col.value, op: op.value, value: val.hidden ? '' : val.value.trim()});
  return row;
 };
 for (const f of b.filters) filters.append(filterRow(f));
 const msg = h('span', {class: 'rp-msg', role: 'status'});
 form.append(h('h3', {text: b.id ? 'Edit ' + b.name : 'New custom report'}),
  h('label', {class: 'rp-field'}, h('span', {text: 'Name'}), name),
  h('div', {class: 'rp-field'}, h('span', {text: 'Columns'}), colBoxes),
  h('div', {class: 'rp-field'}, h('span', {text: 'Only devices where'}), filters,
   h('div', {class: 'rp-row'}, h('button', {type: 'button', class: 'button secondary', text: 'Add a filter', onclick: () => { filters.append(filterRow({})); dirty(); }}))),
  h('div', {class: 'rp-row'}, h('label', {}, 'Sort by ', sort), h('label', {class: 'rp-check'}, desc, ' Highest or latest first')),
  h('div', {class: 'rp-row'}, h('button', {type: 'submit', class: 'button', text: 'Save report'}),
   h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: () => { building = null; buildBox = null; render(true); }}), msg));
 syncSort(); sort.value = b.sort && chosen().includes(b.sort) ? b.sort : 'device';
 form.addEventListener('submit', e => {
  e.preventDefault();
  const report = {name: name.value, columns: chosen(), filters: [...filters.children].map(r => r.read()), sort: sort.value, descending: desc.checked};
  act(msg, {action: 'custom_save', id: b.id ?? null, report}, () => { building = null; buildBox = null; });
 });
 return form;
}

function render(force) {
 const root = $('rp-root'), live = $('rp-live');
 if (!root) return;
 if (live) { live.textContent = !S ? (failed ? 'Unavailable' : 'Loading…') : ro() ? 'Read-only view' : `${S.schedules.length} schedule${S.schedules.length === 1 ? '' : 's'}`; live.className = 'af-tag ' + (S ? 'af-good' : failed ? 'af-warn' : ''); }
 if (!S) { root.replaceChildren(h('div', {class: 'empty', text: failed ? 'Reports are unavailable. Check hyperx-rmm-ops.service.' : 'Loading…'})); return; }
 if (!force && editing !== null && root.querySelector('.rp-editor')) return; // a background refresh leaves an open editor alone
 const admin = !ro();
 const preset = {preset: 'client', name: 'Monthly client report', kinds: S.client_kinds || ['health', 'patch', 'backups', 'tickets'], formats: ['pdf'], frequency: 'monthly', monthday: 1, at: '08:00'};
 const ed = admin && editing !== null ? editor(editing === 'new' ? {} : editing === 'client' ? preset : S.schedules.find(s => s.id === editing) || {}) : null;
 // The branding and contacts forms keep what is typed in them across the 30-second refresh, until they are saved.
 if (brandDirty || !brandPanel || brandRole !== admin) { brandPanel = brandingPanel(admin); brandDirty = false; brandRole = admin; }
 const ck = JSON.stringify([admin, (S.client_list || []).map(c => [c.id, c.name, c.count])]);
 if (contactsDirty || !contactsBox || ck !== contactsKey) { contactsBox = contactsPanel(admin); contactsDirty = false; contactsKey = ck; }
 const key = JSON.stringify([S.groups, S.clients, S.kinds]);
 if (!dl || key !== dlKey) { dl = downloadPanel(); dlKey = key; } // keeps the choices made in it across refreshes
 const bk = JSON.stringify([admin, building === null ? null : building.id ?? 'new', S.custom, S.columns]);
 if (!buildBox || (bk !== buildKey && !(building && buildBox.dataset.dirty))) { buildBox = builderPanel(admin); buildKey = bk; }
 root.replaceChildren(...[ed, schedulesPanel(admin), dl, buildBox, brandPanel, contactsBox, runsPanel(), changesPanel()].filter(Boolean));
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
