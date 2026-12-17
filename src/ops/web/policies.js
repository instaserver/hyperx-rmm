/* HX POLICIES 1.0: policies and maintenance windows (Administration › Policies & maintenance, #policies).
 * A policy sets device alert thresholds (monitors), the Patch Center ring and the alert routing for every device, for
 * clients, sites or device groups; the more specific level wins, setting by setting. Maintenance windows mute alerts
 * for their devices while they are open. Data: GET /api/policies (hxpolicies.snapshot); changes: POST /api/policies
 * (Settings permission). Ring names come from Patch Center (GET /updates/command/patches/api/state), when it answers. */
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
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const LEVEL = {all: 'All devices', client: 'Client', site: 'Site', group: 'Group', host: 'Device'};
const SEV = {info: 'info', warning: 'warning', critical: 'critical'};
let S = null, failed = false, loading = null, editing = null, editingWindow = null, rings = null, pickedDevice = '';
const ro = () => !S || S.read_only === true || (typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true);
const plural = (n, w) => `${n} ${w}${n === 1 ? '' : 's'}`;
const when = t => t ? new Date(t * 1000).toLocaleString([], {weekday: 'short', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'}) : '—';
const byId = (list, id) => (list || []).find(x => x.id === id);
const policyName = id => (byId(S.policies, id) || {}).name || 'policy ' + id;
const monitor = k => S.monitors.find(m => m.key === k) || {label: k};
const channelLabel = k => (S.channels.find(c => c.key === k) || {}).label || k;
const siteLabel = s => { const c = byId(S.clients, s.client); return (c ? c.name + ' / ' : '') + s.name; };

// ------------------------------------------------------------ data
async function load() {
 if (loading) return loading;
 loading = (async () => {
  try {
   const r = await fetch('/api/policies', {cache: 'no-store', credentials: 'same-origin'});
   if (!r.ok) throw Error();
   S = await r.json(); failed = false;
  } catch (e) { failed = true; }
  finally { loading = null; }
  if (location.hash === '#policies') render();
 })();
 return loading;
}
async function loadRings() {
 if (rings !== null) return;
 rings = [];
 try {
  const r = await fetch('/updates/command/patches/api/state', {cache: 'no-store', credentials: 'same-origin'});
  if (r.ok) rings = ((await r.json()).rings || []).map(x => x.name);
 } catch (e) { /* Patch Center not reachable: type the ring name */ }
}
async function post(body) {
 const r = await fetch('/api/policies', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json', 'X-HX-Policies': '1'}, body: JSON.stringify(body)});
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (!r.ok) throw Error(j.error || 'The change was not saved (' + r.status + ')');
 return j;
}
async function act(msg, body, done) {
 msg.textContent = 'Saving…'; msg.className = 'px-msg';
 try { const r = await post(body); msg.textContent = 'Saved'; if (done) done(r); await load(); }
 catch (e) { msg.textContent = e.message; msg.className = 'px-msg px-bad'; }
}

// ------------------------------------------------------------ shared pieces
function chip(text, kind) { return h('span', {class: 'px-chip' + (kind ? ' px-' + kind : ''), text}); }
function targetChips(t) {
 const out = [];
 if (t.all) out.push(chip('All devices', 'all'));
 for (const id of t.clients || []) out.push(chip('Client: ' + ((byId(S.clients, id) || {}).name || 'deleted client'), 'client'));
 for (const id of t.sites || []) { const s = byId(S.sites, id); out.push(chip('Site: ' + (s ? siteLabel(s) : 'deleted site'), 'site')); }
 for (const id of t.groups || []) out.push(chip('Group: ' + ((byId(S.groups, id) || {}).name || 'deleted group'), 'group'));
 for (const n of t.hosts || []) out.push(chip(n, 'host'));
 return out.length ? out : [chip('Nowhere yet', 'none')];
}
function monitorText(k, v) {
 const m = monitor(k);
 if (v.severity === 'off') return m.label + ': off';
 return m.label + (v.value !== undefined ? ` ${v.value}${m.unit === 'percent' ? '%' : ' ' + m.unit}` : '') + ` (${v.severity})`;
}
function routingText(r) {
 return r.channels.length ? `Alerts to ${r.channels.map(channelLabel).join(', ')} from ${r.min_severity}` : 'No notifications';
}
function settingChips(s) {
 const out = [];
 for (const [k, v] of Object.entries(s.monitors || {})) out.push(chip(monitorText(k, v), 'mon'));
 if (s.patching && s.patching.ring) out.push(chip('Patch ring: ' + s.patching.ring, 'ring'));
 if (s.routing) out.push(chip(routingText(s.routing), 'route'));
 return out.length ? out : [chip('Sets nothing yet', 'none')];
}
// A list of things picked from a select, shown as removable chips. el.value() gives the ids.
function picker(options, chosen, placeholder) {
 const ids = new Set(chosen || []);
 const box = h('div', {class: 'px-picker'});
 const chips = h('span', {class: 'px-chips'});
 const sel = h('select', {'aria-label': placeholder});
 const draw = () => {
  chips.replaceChildren(...[...ids].map(id => { const o = options.find(x => x[0] === id);
   return h('span', {class: 'px-chip px-pick'}, o ? o[1] : 'deleted', h('button', {type: 'button', class: 'px-x', 'aria-label': 'Remove', text: '×', onclick: () => { ids.delete(id); draw(); }})); }));
  sel.replaceChildren(h('option', {value: '', text: placeholder}), ...options.filter(o => !ids.has(o[0])).map(o => h('option', {value: String(o[0]), text: o[1]})));
 };
 sel.addEventListener('change', () => { if (sel.value) { const o = options.find(x => String(x[0]) === sel.value); if (o) ids.add(o[0]); draw(); } });
 draw();
 box.append(sel, chips);
 box.value = () => [...ids];
 return box;
}
function targetsEditor(t, withHosts) {
 t = t || {};
 const all = h('input', {type: 'checkbox', checked: t.all});
 const clients = picker(S.clients.map(c => [c.id, c.name]), t.clients, 'Add a client…');
 const sites = picker(S.sites.map(s => [s.id, siteLabel(s)]), t.sites, 'Add a site…');
 const groups = picker(S.groups.map(g => [g.id, g.name]), t.groups, 'Add a device group…');
 const known = Object.keys(S.devices).sort();
 const hosts = withHosts ? h('input', {type: 'text', list: 'px-known', placeholder: 'Device names, comma separated (FS01, FS02)', value: (t.hosts || []).join(', ')}) : null;
 const box = h('div', {class: 'px-targets'},
  h('label', {class: 'px-check'}, all, ' Every device'),
  h('div', {class: 'px-tgrid'}, h('span', {class: 'px-lbl', text: 'Clients'}), clients, S.sites.length ? h('span', {class: 'px-lbl', text: 'Sites'}) : null, S.sites.length ? sites : null,
   h('span', {class: 'px-lbl', text: 'Device groups'}), groups, withHosts ? h('span', {class: 'px-lbl', text: 'Devices'}) : null, hosts),
  withHosts ? h('datalist', {id: 'px-known'}, ...known.map(n => h('option', {value: n}))) : null);
 box.value = () => {
  const out = {all: all.checked, clients: clients.value(), sites: S.sites.length ? sites.value() : [], groups: groups.value()};
  if (withHosts) out.hosts = hosts.value.split(/[\s,;]+/).map(x => x.trim().toUpperCase()).filter(Boolean);
  return out;
 };
 return box;
}

// ------------------------------------------------------------ policies
function policyCard(p, msg) {
 return h('article', {class: 'px-card' + (p.enabled ? '' : ' px-off')},
  h('div', {class: 'px-card-head'},
   h('div', {}, h('h3', {text: p.name}), p.enabled ? null : chip('Off', 'none'), h('span', {class: 'px-prio', text: 'Priority ' + p.priority}),
    p.description ? h('p', {class: 'px-desc', text: p.description}) : null),
   h('div', {class: 'px-count'}, h('b', {text: p.devices}), h('small', {text: p.devices === 1 ? 'device' : 'devices'}))),
  h('div', {class: 'px-row'}, h('span', {class: 'px-lbl', text: 'Applies to'}), h('span', {class: 'px-chips'}, ...targetChips(p.targets))),
  h('div', {class: 'px-row'}, h('span', {class: 'px-lbl', text: 'Sets'}), h('span', {class: 'px-chips'}, ...settingChips(p.settings))),
  ro() ? null : h('div', {class: 'px-actions'},
   h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'Change', onclick: () => { editing = p.id; render(); }}),
   h('button', {type: 'button', class: 'button secondary danger', 'data-hx-change': true, text: 'Delete',
    onclick: () => { if (confirm(`Delete the policy ${p.name}? Its devices fall back to the settings of the level above.`)) act(msg, {action: 'policy_delete', id: p.id}); }})));
}
function policyEditor(p, msg) {
 p = p || {name: '', description: '', enabled: true, priority: 50, settings: {}, targets: {all: false, clients: [], sites: [], groups: []}};
 const s = p.settings || {};
 const name = h('input', {type: 'text', maxlength: 60, required: true, value: p.name, placeholder: 'For example Servers, Example Dental or Kiosks', 'aria-label': 'Policy name'});
 const desc = h('input', {type: 'text', maxlength: 300, value: p.description, placeholder: 'What it is for (optional)', 'aria-label': 'Description'});
 const enabled = h('input', {type: 'checkbox', checked: p.enabled});
 const prio = h('input', {type: 'number', min: 1, max: 100, step: 1, value: String(p.priority), 'aria-label': 'Priority'});
 const targets = targetsEditor(p.targets, false);
 // Monitors: each row either inherits or sets its own severity and threshold.
 const mons = S.monitors.map(m => {
  const own = (s.monitors || {})[m.key];
  const on = h('input', {type: 'checkbox', checked: !!own, 'aria-label': 'Set ' + m.label + ' here'});
  const sev = h('select', {'aria-label': 'Severity'}, ...S.severities.map(x => h('option', {value: x, text: x})));
  sev.value = own ? own.severity : m.default;
  const val = m.unit ? h('input', {type: 'number', min: m.min, max: m.max, step: 1, value: String(own && own.value !== undefined ? own.value : m.value), 'aria-label': m.label + ' value'}) : null;
  const sync = () => { sev.disabled = !on.checked; if (val) val.disabled = !on.checked || sev.value === 'off'; };
  on.addEventListener('change', sync); sev.addEventListener('change', sync); sync();
  const tr = h('tr', {}, h('td', {}, on), h('td', {text: m.label}), h('td', {}, sev), h('td', {}, val ? h('span', {class: 'px-inline'}, val, h('small', {text: m.unit === 'percent' ? '%' : m.unit})) : '—'));
  tr.get = () => on.checked ? [m.key, Object.assign({severity: sev.value}, val ? {value: Number(val.value || m.min)} : {})] : null;
  return tr;
 });
 const ringOn = h('input', {type: 'checkbox', checked: !!(s.patching && s.patching.ring)});
 const ring = h('input', {type: 'text', maxlength: 32, list: 'px-rings', value: (s.patching || {}).ring || '', placeholder: 'Patch Center ring, e.g. Pilot', 'aria-label': 'Patch ring'});
 const ringList = h('datalist', {id: 'px-rings'}, ...(rings || []).map(r => h('option', {value: r})));
 const rtOn = h('input', {type: 'checkbox', checked: !!s.routing});
 const chans = S.channels.map(c => { const cb = h('input', {type: 'checkbox', value: c.key, checked: s.routing ? s.routing.channels.includes(c.key) : false}); return h('label', {class: 'px-check'}, cb, ' ' + c.label); });
 const minSev = h('select', {'aria-label': 'Lowest severity'}, ...Object.keys(SEV).map(x => h('option', {value: x, text: x})));
 minSev.value = s.routing ? s.routing.min_severity : 'warning';
 const syncRt = () => { for (const l of chans) l.querySelector('input').disabled = !rtOn.checked; minSev.disabled = !rtOn.checked; ring.disabled = !ringOn.checked; };
 rtOn.addEventListener('change', syncRt); ringOn.addEventListener('change', syncRt); syncRt();
 const f = h('form', {class: 'px-editor', 'data-hx-change': true},
  h('h3', {text: p.id ? 'Change ' + p.name : 'New policy'}),
  h('div', {class: 'px-grid2'}, h('label', {class: 'px-field'}, h('span', {text: 'Name'}), name), h('label', {class: 'px-field'}, h('span', {text: 'Description'}), desc),
   h('label', {class: 'px-field'}, h('span', {text: 'Priority (1–100, the higher wins at the same level)'}), prio), h('label', {class: 'px-check'}, enabled, ' Policy is on')),
  h('fieldset', {}, h('legend', {text: 'Applies to'}), h('p', {class: 'px-hint', text: 'Settings are worked out per device: All devices, then the client, then the site, then device groups. A more specific policy overrides only what it sets.'}), targets),
  h('fieldset', {}, h('legend', {text: 'Monitors'}), h('p', {class: 'px-hint', text: 'Tick a monitor to give these devices their own severity and threshold. Unticked monitors follow the level above, and in the end Settings › Warnings & thresholds.'}),
   h('table', {class: 'px-table'}, h('thead', {}, h('tr', {}, h('th', {text: 'Set'}), h('th', {text: 'Monitor'}), h('th', {text: 'Severity'}), h('th', {text: 'Threshold'}))), h('tbody', {}, ...mons))),
  h('fieldset', {}, h('legend', {text: 'Patching'}), h('label', {class: 'px-check'}, ringOn, ' Put these devices in a Patch Center ring'), ring, ringList,
   h('p', {class: 'px-hint', text: 'The ring brings its own install window, delay and restart policy. A ring chosen for a device on Patch management always wins over a policy.'})),
  h('fieldset', {}, h('legend', {text: 'Alert routing'}), h('label', {class: 'px-check'}, rtOn, ' Route these devices\' alerts'),
   h('div', {class: 'px-chans'}, ...chans), h('label', {class: 'px-field px-narrow'}, h('span', {text: 'From severity'}), minSev),
   h('p', {class: 'px-hint', text: 'Incidents about these devices go only to the ticked channels (each channel keeps its own quiet hours and digest). Tick none to show their incidents without notifying anyone. Recoveries follow the channels of their incident.'})),
  h('p', {class: 'px-hint', text: 'Automation workflows can be limited to the devices this policy covers: add the condition Policy covers the device on the Automation page.'}),
  h('div', {class: 'px-actions'}, h('button', {type: 'submit', class: 'button', text: p.id ? 'Save policy' : 'Create policy'}),
   h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: () => { editing = null; render(); }})));
 f.addEventListener('submit', e => {
  e.preventDefault();
  const settings = {monitors: Object.fromEntries(mons.map(r => r.get()).filter(Boolean))};
  if (ringOn.checked && ring.value.trim()) settings.patching = {ring: ring.value.trim()};
  if (rtOn.checked) settings.routing = {channels: chans.map(l => l.querySelector('input')).filter(x => x.checked).map(x => x.value), min_severity: minSev.value};
  act(msg, {action: 'policy_save', id: p.id, name: name.value, description: desc.value, enabled: enabled.checked, priority: Number(prio.value), settings, targets: targets.value()},
   () => { editing = null; });
 });
 return f;
}
function policiesPanel() {
 const msg = h('span', {class: 'px-msg', role: 'status'});
 const list = S.policies.slice().sort((a, b) => a.name.localeCompare(b.name));
 return h('article', {class: 'panel px-panel'},
  h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Policies'}),
   h('p', {text: 'One policy per kind of device or customer: alert thresholds, the patch ring and who hears about incidents. Assign it to every device, a client, a site or a device group.'})), msg),
  !ro() && editing === null ? h('button', {type: 'button', class: 'button', 'data-hx-change': true, text: 'New policy', onclick: async () => { await loadRings(); editing = 0; render(); }}) : null,
  !ro() && editing !== null ? policyEditor(editing ? byId(S.policies, editing) : null, msg) : null,
  list.length ? h('div', {class: 'px-grid'}, ...list.map(p => policyCard(p, msg)))
   : h('p', {class: 'px-none', text: 'No policies yet. Every device follows Settings › Warnings & thresholds, Notifications and its Patch Center ring.'}));
}

// ------------------------------------------------------------ maintenance windows
function windowState(w) {
 if (!w.enabled) return chip('Off', 'none');
 if (w.open) return chip('Open until ' + when(w.ends), 'open');
 if (w.next) return chip('Next ' + when(w.next), 'next');
 return chip('Ended', 'none');
}
function toLocalInput(t) { const d = new Date(t * 1000); d.setMinutes(d.getMinutes() - d.getTimezoneOffset()); return d.toISOString().slice(0, 16); }
function windowEditor(w, msg) {
 const now = Math.floor(Date.now() / 1000);
 w = w || {name: '', note: '', enabled: true, targets: {all: false, clients: [], sites: [], groups: [], hosts: []}, schedule: {kind: 'once', start: now, end: now + 7200}};
 const sc = w.schedule;
 const name = h('input', {type: 'text', maxlength: 60, required: true, value: w.name, placeholder: 'For example Server room move or Weekly backup window', 'aria-label': 'Window name'});
 const note = h('input', {type: 'text', maxlength: 300, value: w.note, placeholder: 'Note (optional)', 'aria-label': 'Note'});
 const enabled = h('input', {type: 'checkbox', checked: w.enabled});
 const kind = h('select', {'aria-label': 'Schedule'}, h('option', {value: 'once', text: 'One-off'}), h('option', {value: 'weekly', text: 'Every week'}));
 kind.value = sc.kind;
 const start = h('input', {type: 'datetime-local', value: toLocalInput(sc.kind === 'once' ? sc.start : now), 'aria-label': 'Start'});
 const end = h('input', {type: 'datetime-local', value: toLocalInput(sc.kind === 'once' ? sc.end : now + 7200), 'aria-label': 'End'});
 const days = h('span', {class: 'px-days'}, ...DAYS.map((d, i) => h('label', {}, h('input', {type: 'checkbox', value: String(i), checked: sc.kind === 'weekly' && sc.days.includes(i)}), d)));
 const at = h('input', {type: 'time', value: sc.kind === 'weekly' ? sc.at : '22:00', 'aria-label': 'Start time'});
 const mins = h('input', {type: 'number', min: 15, max: 1440, step: 15, value: String(sc.kind === 'weekly' ? sc.minutes : 120), 'aria-label': 'Length in minutes'});
 const once = h('div', {class: 'px-inline'}, h('label', {class: 'px-field'}, h('span', {text: 'Start (your time)'}), start), h('label', {class: 'px-field'}, h('span', {text: 'End (your time)'}), end));
 const weekly = h('div', {class: 'px-inline'}, days, h('label', {class: 'px-field'}, h('span', {text: `Start (server time, ${S.tz})`}), at), h('label', {class: 'px-field'}, h('span', {text: 'Minutes'}), mins));
 const sync = () => { once.hidden = kind.value !== 'once'; weekly.hidden = kind.value !== 'weekly'; };
 kind.addEventListener('change', sync); sync();
 const targets = targetsEditor(w.targets, true);
 const f = h('form', {class: 'px-editor', 'data-hx-change': true},
  h('h3', {text: w.id ? 'Change ' + w.name : 'New maintenance window'}),
  h('div', {class: 'px-grid2'}, h('label', {class: 'px-field'}, h('span', {text: 'Name'}), name), h('label', {class: 'px-field'}, h('span', {text: 'Note'}), note),
   h('label', {class: 'px-field'}, h('span', {text: 'Schedule'}), kind), h('label', {class: 'px-check'}, enabled, ' Window is on')),
  once, weekly,
  h('fieldset', {}, h('legend', {text: 'Devices'}), targets),
  h('p', {class: 'px-hint', text: 'While the window is open, Sentinel opens no incidents and sends no notifications about these devices. An incident that is already open stays open.'}),
  h('div', {class: 'px-actions'}, h('button', {type: 'submit', class: 'button', text: w.id ? 'Save window' : 'Create window'}),
   h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: () => { editingWindow = null; render(); }})));
 f.addEventListener('submit', e => {
  e.preventDefault();
  const schedule = kind.value === 'once'
   ? {kind: 'once', start: Math.floor(new Date(start.value).getTime() / 1000), end: Math.floor(new Date(end.value).getTime() / 1000)}
   : {kind: 'weekly', days: [...days.querySelectorAll('input:checked')].map(x => Number(x.value)), at: at.value, minutes: Number(mins.value)};
  act(msg, {action: 'window_save', id: w.id, name: name.value, note: note.value, enabled: enabled.checked, targets: targets.value(), schedule}, () => { editingWindow = null; });
 });
 return f;
}
function muteNow(msg) {
 const known = Object.keys(S.devices).sort();
 const what = h('select', {'aria-label': 'What to mute'}, h('option', {value: 'hosts', text: 'these devices'}), ...S.groups.map(g => h('option', {value: 'g' + g.id, text: 'every device in ' + g.name})),
  ...S.clients.map(c => h('option', {value: 'c' + c.id, text: 'every device of ' + c.name})));
 const hosts = h('input', {type: 'text', list: 'px-known-mute', placeholder: 'FS01, FS02', 'aria-label': 'Devices'});
 const len = h('select', {'aria-label': 'For how long'}, ...[[30, '30 minutes'], [60, '1 hour'], [120, '2 hours'], [240, '4 hours'], [480, '8 hours'], [1440, '24 hours']].map(([v, t]) => h('option', {value: String(v), text: t})));
 len.value = '60';
 what.addEventListener('change', () => { hosts.hidden = what.value !== 'hosts'; });
 const f = h('form', {class: 'px-inline px-mute', 'data-hx-change': true}, h('span', {text: 'Mute alerts now for'}), what, hosts, h('datalist', {id: 'px-known-mute'}, ...known.map(n => h('option', {value: n}))),
  h('span', {text: 'for'}), len, h('button', {type: 'submit', class: 'button', text: 'Mute now'}));
 f.addEventListener('submit', e => {
  e.preventDefault();
  const v = what.value, t = {all: false, clients: [], sites: [], groups: [], hosts: []};
  if (v === 'hosts') t.hosts = hosts.value.split(/[\s,;]+/).map(x => x.trim().toUpperCase()).filter(Boolean);
  else if (v[0] === 'g') t.groups = [Number(v.slice(1))];
  else t.clients = [Number(v.slice(1))];
  act(msg, {action: 'window_now', minutes: Number(len.value), targets: t});
 });
 return f;
}
function windowsPanel() {
 const msg = h('span', {class: 'px-msg', role: 'status'});
 const list = S.windows.slice().sort((a, b) => (b.open - a.open) || ((a.next || 9e12) - (b.next || 9e12)) || a.name.localeCompare(b.name));
 const rows = list.map(w => h('tr', {class: w.open ? 'px-open-row' : ''},
  h('td', {}, h('b', {text: w.name}), w.note ? h('small', {class: 'px-desc', text: ' ' + w.note}) : null),
  h('td', {}, windowState(w)), h('td', {text: w.text}),
  h('td', {}, h('span', {class: 'px-chips'}, ...targetChips(w.targets))), h('td', {text: String(w.hosts_now.length)}),
  ro() ? null : h('td', {}, h('div', {class: 'px-tdact'},
   w.open && w.schedule.kind === 'once' ? h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'End now', onclick: () => act(msg, {action: 'window_end', id: w.id})}) : null,
   h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'Change', onclick: () => { editingWindow = w.id; render(); }}),
   h('button', {type: 'button', class: 'button secondary danger', 'data-hx-change': true, text: 'Delete', onclick: () => { if (confirm(`Delete the maintenance window ${w.name}?`)) act(msg, {action: 'window_delete', id: w.id}); }})))));
 const openCount = list.filter(w => w.open).length;
 return h('article', {class: 'panel px-panel'},
  h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Maintenance windows'}),
   h('p', {text: `Planned work: alerts about these devices are muted while a window is open. Weekly windows use the server's time zone (${S.tz}).`})), msg),
  openCount ? h('p', {class: 'px-banner', text: `${plural(openCount, 'window')} open now: ${plural(Object.values(S.devices).filter(d => d.maintenance.length).length, 'device')} muted.`}) : null,
  ro() ? null : muteNow(msg),
  !ro() && editingWindow === null ? h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'Plan a window', onclick: () => { editingWindow = 0; render(); }}) : null,
  !ro() && editingWindow !== null ? windowEditor(editingWindow ? byId(S.windows, editingWindow) : null, msg) : null,
  list.length ? h('div', {class: 'px-tablewrap'}, h('table', {class: 'px-table'},
   h('thead', {}, h('tr', {}, ...['Window', 'State', 'When', 'Applies to', 'Devices'].map(x => h('th', {text: x})), ro() ? null : h('th', {text: ''}))), h('tbody', {}, ...rows)))
   : h('p', {class: 'px-none', text: 'No maintenance windows.'}));
}

// ------------------------------------------------------------ one device
function devicePanel() {
 const known = Object.keys(S.devices).sort();
 const input = h('input', {type: 'search', list: 'px-known-dev', placeholder: 'Device name', value: pickedDevice, 'aria-label': 'Device'});
 const out = h('div', {class: 'px-effective'});
 const draw = () => {
  const name = input.value.trim().toUpperCase(), e = S.devices[name];
  pickedDevice = name;
  if (!name) { out.replaceChildren(h('p', {class: 'px-none', text: 'Pick a device to see which policies apply to it, and where each setting comes from.'})); return; }
  if (!e) { out.replaceChildren(h('p', {class: 'px-none', text: 'Not a device in the fleet.'})); return; }
  const src = id => h('small', {class: 'px-src', text: 'from ' + policyName(id)});
  out.replaceChildren(
   h('div', {class: 'px-row'}, h('span', {class: 'px-lbl', text: 'Policies'}), e.policies.length
    ? h('ol', {class: 'px-chain'}, ...e.policies.map(p => h('li', {}, h('b', {text: p.name}), ` · ${LEVEL[p.level]}${p.level === 'all' ? '' : ': ' + p.via}`)))
    : h('span', {class: 'px-none', text: 'None: server-wide settings only'})),
   h('div', {class: 'px-row'}, h('span', {class: 'px-lbl', text: 'Monitors'}), Object.keys(e.monitors).length
    ? h('ul', {class: 'px-list'}, ...Object.entries(e.monitors).map(([k, v]) => h('li', {}, monitorText(k, v), ' ', src(v.policy))))
    : h('span', {class: 'px-none', text: 'Warnings & thresholds'})),
   h('div', {class: 'px-row'}, h('span', {class: 'px-lbl', text: 'Patch ring'}), e.ring ? h('span', {}, e.ring.value, ' ', src(e.ring.policy)) : h('span', {class: 'px-none', text: 'Chosen on Patch management'})),
   h('div', {class: 'px-row'}, h('span', {class: 'px-lbl', text: 'Alert routing'}), e.routing ? h('span', {}, routingText(e.routing), ' ', src(e.routing.policy)) : h('span', {class: 'px-none', text: 'Every notification channel'})),
   h('div', {class: 'px-row'}, h('span', {class: 'px-lbl', text: 'Maintenance'}), e.maintenance.length
    ? h('span', {}, chip('Muted', 'open'), ' ', e.maintenance.map(id => (byId(S.windows, id) || {}).name).join(', '))
    : h('span', {class: 'px-none', text: 'Not in a window now'})));
 };
 input.addEventListener('input', draw); draw();
 return h('article', {class: 'panel px-panel'},
  h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Effective settings of a device'}), h('p', {text: 'The result of every policy and window for one device.'}))),
  h('div', {class: 'px-inline'}, input, h('datalist', {id: 'px-known-dev'}, ...known.map(n => h('option', {value: n})))), out);
}
function changesPanel() {
 if (!S.changes || !S.changes.length) return null;
 return h('details', {class: 'panel px-panel'}, h('summary', {text: 'Recent changes'}),
  h('ul', {class: 'px-changes'}, ...S.changes.map(c => h('li', {}, h('time', {text: new Date(c.ts * 1000).toLocaleString()}), ' ', h('span', {text: c.actor.split(' @ ')[0]}), ': ', c.summary))));
}
function render() {
 const root = $('px-root'), live = $('px-live');
 if (!root) return;
 if (live) {
  const open = S ? S.windows.filter(w => w.open).length : 0;
  live.textContent = !S ? (failed ? 'Unavailable' : 'Loading…') : `${plural(S.policies.length, 'policy').replace('policys', 'policies')}${open ? ' · ' + plural(open, 'window') + ' open' : ''}`;
  live.className = 'af-tag ' + (S ? (open ? 'af-warn' : 'af-good') : failed ? 'af-warn' : '');
 }
 if (!S) { root.replaceChildren(h('div', {class: 'empty', text: failed ? 'Policies are unavailable. Check hyperx-rmm-ops.service.' : 'Loading…'})); return; }
 root.replaceChildren(...[policiesPanel(), windowsPanel(), devicePanel(), changesPanel()].filter(Boolean));
}
function onRoute() { if (location.hash === '#policies') { render(); load(); } }
window.hxPolicies = {get data() { return S; }, reload: load};
function init() {
 window.addEventListener('hashchange', onRoute);
 window.addEventListener('hx-role', () => { if (location.hash === '#policies') render(); });
 if (location.hash === '#policies') load();
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
