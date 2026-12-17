/* HX AUTOMATION 1.0: Management › Automation (#automation).
 * Workflows: a trigger (incident, metric threshold, device joins a group, schedule, new vulnerability finding),
 * conditions and up to five actions (notify, open an incident, tag, add to a group, read-only check, approval request).
 * Nothing here or in the engine changes a device by itself. An approval request runs only when an administrator clicks
 * Approve: the browser then starts it through the same Script Library, Patch management or Proxmox call as those pages,
 * with this administrator's session, and reports the outcome back.
 * Data: GET /api/automation (hxautomation.snapshot); changes: POST /api/automation. Read-only users see everything and
 * get no change controls (the server refuses their changes anyway). Change controls carry data-hx-change. */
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
const TRIGGERS = {incident: 'A Sentinel incident opens', metric: 'A metric crosses a threshold', device_joined: 'A device joins a group',
 schedule: 'On a schedule', vulnerability: 'A new vulnerability finding'};
const ACTIONS = {notify: 'Send a notification', incident: 'Open an incident', tag: 'Tag the device', group: 'Add the device to a static group',
 check: 'Run a read-only check', approval: 'Ask an administrator to approve…'};
const CONDS = {group: 'Device group', tag: 'Device tag', platform: 'Platform', name: 'Device name', severity: 'Severity', time: 'Time of day', weekday: 'Weekday', policy: 'Policy'};
const COND_OPS = {group: [['in', 'is in'], ['not_in', 'is not in']], tag: [['has', 'has'], ['lacks', 'does not have']], platform: [['is', 'is'], ['is_not', 'is not']],
 name: [['matches', 'matches'], ['not_matches', 'does not match']], severity: [['at_least', 'is at least']], time: [['between', 'is between']], weekday: [['in', 'is one of']], policy: [['in', 'covers the device'], ['not_in', 'does not cover the device']]};
const APPROVALS = {script: 'Run a Script Library script', patch: 'Install approved updates (Patch management)', snapshot: 'Take a Proxmox snapshot'};
const DONE = {notify: 'Notification', incident: 'Incident', tag: 'Tag', group: 'Group', check: 'Check', approval: 'Approval request'};
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const SEVERITIES = ['info', 'low', 'medium', 'warning', 'high', 'critical'];
let S = null, failed = false, loading = null, editing = null, scripts = null, timer = 0;
const ro = () => !S || S.read_only === true || (typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true);
const when = t => t ? new Date(t * 1000).toLocaleString([], {month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'}) : '—';
const groupName = id => ((S && S.groups.find(g => g.id === id)) || {}).name || 'group ' + id;
const probeName = id => ((S && S.probes.find(p => p.id === id)) || {}).name || 'probe ' + id;
const localZone = () => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC'; } catch (e) { return 'UTC'; } };

// ------------------------------------------------------------ data
async function load() {
 if (loading) return loading;
 loading = (async () => {
  try {
   const r = await fetch('/api/automation', {cache: 'no-store', credentials: 'same-origin'});
   if (!r.ok) throw Error();
   S = await r.json(); failed = false;
  } catch (e) { failed = true; }
  finally { loading = null; }
  render();
 })();
 return loading;
}
async function post(body) {
 const r = await fetch('/api/automation', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json', 'X-HX-Automation': '1'}, body: JSON.stringify(body)});
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (!r.ok) throw Error(j.error || (r.status === 403 ? 'Read-only access: ask a HyperX RMM administrator to make this change' : 'The change was not saved (HTTP ' + r.status + ')'));
 return j;
}
async function act(msg, body, done) {
 msg.textContent = 'Saving…'; msg.className = 'au-msg';
 try { const j = await post(body); msg.textContent = 'Saved.'; msg.className = 'au-msg au-ok'; if (done) done(j); await load(); }
 catch (e) { msg.textContent = e.message; msg.className = 'au-msg au-err'; }
}
async function loadScripts() {
 if (scripts) return scripts;
 try {
  const r = await fetch('/updates/remote/scripts/api/state', {cache: 'no-store', credentials: 'same-origin'});
  scripts = r.ok ? ((await r.json()).scripts || []) : [];
 } catch (e) { scripts = []; }
 return scripts;
}

// ------------------------------------------------------------ describing a workflow in words
function triggerText(t, tz) {
 if (t.type === 'incident') return `A ${t.min_level === 'critical' ? 'critical' : 'warning or critical'} incident opens` + (t.contains ? ` mentioning “${t.contains}”` : '');
 if (t.type === 'metric') return `${{cpu: 'CPU', memory: 'Memory', disk: 'Fullest disk'}[t.metric]} ${t.op} ${t.value}%` + (t.minutes ? ` for ${t.minutes} min` : '');
 if (t.type === 'device_joined') return `A device joins ${groupName(t.group)}`;
 if (t.type === 'schedule') return (t.every === 'hourly' ? `Hourly at :${t.time.slice(3)}` : `Daily at ${t.time}`) + (t.days.length < 7 ? ' on ' + t.days.map(d => DAYS[d]).join(', ') : '') + ` (${tz})` + (t.group ? `, for each device in ${groupName(t.group)}` : '');
 if (t.type === 'vulnerability') return `New ${t.min_level}${t.min_level === 'critical' ? '' : ' or higher'} finding` + (t.kev_only ? ', known exploited only' : '');
 return t.type;
}
function actionText(a) {
 if (a.type === 'notify') return `Notify (${a.severity})`;
 if (a.type === 'incident') return `Open a ${a.level} incident`;
 if (a.type === 'tag') return `Tag “${a.tag}”`;
 if (a.type === 'group') return `Add to ${groupName(a.group)}`;
 if (a.type === 'check') return a.check === 'probe' ? `Run probe ${probeName(a.probe)}` : 'Check device health';
 return 'Approval: ' + ({script: `script ${a.script_name || a.script}`, patch: 'install updates', snapshot: 'snapshot'}[a.kind]);
}
function approvalText(a) {
 const p = a.params || {};
 if (a.kind === 'script') return `Run the script “${p.script_name || p.script}”${p.version ? ' version ' + p.version : ''} on ${a.device} (time limit ${Math.round((p.timeout || 300) / 60)} min)` +
  (p.params && Object.keys(p.params).length ? ' with ' + Object.entries(p.params).map(([k, v]) => `${k} = ${String(v).slice(0, 60)}`).join(', ') : '');
 if (a.kind === 'patch') return `Install the approved pending updates on ${a.device} (restart: ${({never: 'never', if_required: 'if required', ring: 'as its ring says'})[p.reboot] || 'never'})`;
 return `Take a Proxmox snapshot of ${a.device}`;
}

// ------------------------------------------------------------ approving runs the step through the owning page's API
async function callJSON(url, body, headers) {
 const r = await fetch(url, {method: 'POST', credentials: 'same-origin', cache: 'no-store', headers: Object.assign({'Content-Type': 'application/json'}, headers || {}), body: JSON.stringify(body)});
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (!r.ok || j.error) throw Error(j.error || 'Request failed (HTTP ' + r.status + ')');
 return j;
}
async function execute(a) {
 const p = a.params || {};
 if (a.kind === 'script') {
  // HX SCRIPT LIBRARY 1.1.0: the run route is scripts/api/run; parameter values and a pinned version go with it.
  const body = {script: p.script, hosts: [a.device], timeout: p.timeout || 300, confirm: true, target: ('Automation: ' + a.name).slice(0, 80)};
  if (p.params && Object.keys(p.params).length) body.params = p.params;
  if (p.version) body.version = p.version;
  const j = await callJSON('/updates/remote/scripts/api/run', body);
  return 'Script run started (run ' + j.id + '); see Script Library';
 }
 if (a.kind === 'patch') {
  const j = await callJSON('/updates/command/patches/api/install', {hosts: [a.device], reboot: p.reboot || 'never', confirm: true}, {'X-HX-Patch': '1'});
  return 'Install started' + ((j.skipped || []).length ? '; skipped: ' + j.skipped.join('; ') : '') + '; see Patch management';
 }
 const j = await callJSON('/api/proxmox', {action: 'snapshot', host: a.device, note: ('Automation: ' + a.name).slice(0, 160)}, {'X-HX-Proxmox': '1'});
 return j.message || 'Snapshot started; see the device page';
}
async function approve(a, msg, box) {
 for (const b of box.querySelectorAll('button')) b.disabled = true;
 msg.className = 'au-msg'; msg.textContent = 'Approving…';
 let approved;
 try { approved = (await post({action: 'approval_approve', id: a.id})).approval; }
 catch (e) { msg.textContent = e.message; msg.className = 'au-msg au-err'; await load(); return; }
 msg.textContent = 'Approved. Starting…';
 let ok = true, text;
 try { text = await execute(approved); } catch (e) { ok = false; text = e.message; }
 try { await post({action: 'approval_result', id: a.id, ok, message: String(text).slice(0, 300)}); } catch (e) { /* shown below */ }
 msg.textContent = text; msg.className = 'au-msg ' + (ok ? 'au-ok' : 'au-err');
 setTimeout(load, 1500);
}

// ------------------------------------------------------------ page
function table(heads, rows, empty) {
 if (!rows.length) return h('div', {class: 'empty', text: empty});
 return h('div', {class: 'tablewrap'}, h('table', {}, h('thead', {}, h('tr', {}, heads.map(x => h('th', {text: x})))), h('tbody', {}, rows)));
}
function kpi(label, value, detail) { return h('article', {class: 'card kpi'}, h('div', {class: 'label', text: label}), h('div', {class: 'value', text: String(value)}), h('div', {class: 'detail', text: detail})); }
function confirmButton(label, run) {
 let armed = 0;
 const b = h('button', {type: 'button', class: 'button secondary au-danger', 'data-hx-change': true, text: label, onclick: () => {
  if (armed) { clearTimeout(armed); armed = 0; run(); return; }
  b.textContent = 'Click again to confirm'; armed = setTimeout(() => { armed = 0; b.textContent = label; }, 4000);
 }});
 return b;
}
function render() {
 const root = $('au-root'), live = $('au-live');
 if (!root) return;
 if (!S) { root.replaceChildren(h('p', {class: 'muted', text: failed ? 'Automation is unavailable right now.' : 'Loading…'})); if (live) live.textContent = failed ? 'Unavailable' : 'Loading…'; return; }
 if (live) live.textContent = ro() ? 'Read-only' : 'Live';
 if (editing && root.querySelector('#au-editor')) { renderLists(); return; }   // keep a form someone is filling in
 const admin = !ro();
 const on = S.workflows.filter(w => w.enabled).length, open = S.incidents.filter(i => !i.closed).length;
 root.replaceChildren(
  h('div', {class: 'kpis au-kpis'}, kpi('Workflows on', on, `${S.workflows.length} saved`), kpi('Waiting for approval', S.approvals.length, 'Scripts, patches and snapshots'),
   kpi('Open automation incidents', open, 'Also in Sentinel'), kpi('Runs, last 7 days', S.workflows.reduce((n, w) => n + w.runs_7d, 0), 'Every run is in the audit log')),
  h('p', {class: 'muted', text: 'Workflows notify, open incidents, tag devices, run read-only checks and ask for approval. They never change a device: a script, patch install or snapshot runs only when an administrator approves it here.'}),
  h('div', {class: 'sectionhead'}, h('h2', {text: 'Waiting for approval'}), h('span', {text: 'Approving starts it with your account, exactly as on its own page'})),
  h('div', {id: 'au-approvals'}),
  h('div', {class: 'sectionhead'}, h('h2', {text: 'Workflows'}), admin ? h('button', {type: 'button', class: 'button', 'data-hx-change': true, text: 'New workflow', onclick: () => edit(null)}) : h('span', {text: ''})),
  h('div', {id: 'au-editor-slot'}),
  h('div', {id: 'au-workflows', class: 'panel'}),
  h('div', {class: 'sectionhead'}, h('h2', {text: 'Automation incidents'}), h('span', {text: 'Open until an administrator closes them'})),
  h('div', {id: 'au-incidents', class: 'panel'}),
  h('div', {class: 'sectionhead'}, h('h2', {text: 'Run history'}), h('span', {text: 'Most recent 200 · 90-day retention'})),
  h('div', {id: 'au-runs', class: 'panel'}),
  h('div', {class: 'sectionhead'}, h('h2', {text: 'Decided requests'}), h('span', {text: 'Approved, rejected, expired'})),
  h('div', {id: 'au-decided', class: 'panel'}));
 renderLists();
}
function renderLists() {
 const admin = !ro();
 const ap = $('au-approvals');
 if (ap) ap.replaceChildren(...(S.approvals.length ? S.approvals.map(a => {
  const msg = h('span', {class: 'au-msg', role: 'status'}), box = h('article', {class: 'panel au-approval'});
  box.append(h('div', {class: 'au-approval-what', text: approvalText(a)}),
   h('div', {class: 'detail', text: `${a.name} · ${a.reason}`}),
   h('div', {class: 'detail', text: `Requested ${when(a.created)} · expires ${when(a.expires)}`}),
   admin ? h('div', {class: 'au-inline'}, h('button', {type: 'button', class: 'button', 'data-hx-change': true, text: 'Approve and start', onclick: () => approve(a, msg, box)}),
    h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'Reject', onclick: () => act(msg, {action: 'approval_reject', id: a.id})}), msg) : null);
  return box;
 }) : [h('div', {class: 'panel empty', text: 'Nothing is waiting for approval.'})]));
 const wf = $('au-workflows');
 if (wf) wf.replaceChildren(table(['Workflow', 'When', 'Then', 'Last run', ''], S.workflows.map(w => {
  const d = w.definition, msg = h('span', {class: 'au-msg', role: 'status'});
  return h('tr', {}, h('td', {}, h('b', {text: d.name}), d.description ? h('div', {class: 'detail', text: d.description}) : null, w.enabled ? null : h('div', {class: 'detail', text: 'Off'})),
   h('td', {text: triggerText(d.trigger, d.tz || 'UTC') + (d.conditions.length ? ` · if ${d.conditions.length} condition${d.conditions.length > 1 ? 's' : ''} (${d.match})` : '')}),
   h('td', {text: d.actions.map(actionText).join(' → ')}),
   h('td', {text: w.last_run ? `${when(w.last_run.ts)} · ${w.last_run.outcome}` : 'Never'}),
   h('td', {class: 'au-rowact'}, admin ? [h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: w.enabled ? 'Turn off' : 'Turn on', onclick: () => act(msg, {action: 'workflow_enable', id: w.id, enabled: !w.enabled})}),
    h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'Edit', onclick: () => edit(w)}),
    confirmButton('Delete', () => act(msg, {action: 'workflow_delete', id: w.id})), msg] : null));
 }), 'No workflows yet.' + (admin ? ' Choose New workflow to add one.' : '')));
 const inc = $('au-incidents');
 if (inc) inc.replaceChildren(table(['Level', 'Subject', 'Message', 'Opened', 'Closed', ''], S.incidents.map(i => {
  const msg = h('span', {class: 'au-msg', role: 'status'});
  return h('tr', {}, h('td', {}, h('span', {class: 'au-pill au-' + i.level, text: i.level})), h('td', {text: i.subject}), h('td', {text: i.message}), h('td', {text: when(i.opened)}),
   h('td', {text: i.closed ? `${when(i.closed)} · ${i.closed_by || ''}` : 'Open'}),
   h('td', {}, !i.closed && admin ? [h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'Close', onclick: () => act(msg, {action: 'incident_close', id: i.id})}), msg] : null));
 }), 'No automation incidents.'));
 const runs = $('au-runs');
 if (runs) runs.replaceChildren(table(['Time', 'Workflow', 'Device', 'What happened', 'Actions', 'Result'], S.runs.map(r => h('tr', {},
  h('td', {text: when(r.ts)}), h('td', {text: r.name}), h('td', {text: r.device || '—'}), h('td', {text: r.detail.event || r.detail.note || r.detail.error || ''}),
  h('td', {}, (r.detail.actions || []).map(a => h('div', {class: 'detail', text: `${DONE[a.type] || a.type}: ${a.result}${a.message ? ' · ' + a.message : ''}`}))),
  h('td', {}, h('span', {class: 'au-pill au-' + (r.outcome === 'ok' ? 'healthy' : r.outcome === 'limited' ? 'warning' : 'critical'), text: r.outcome})))), 'No runs yet.'));
 const dec = $('au-decided');
 if (dec) dec.replaceChildren(table(['Request', 'Workflow', 'Decision', 'By', 'Result'], S.decided.map(a => h('tr', {},
  h('td', {text: approvalText(a)}), h('td', {text: a.name}), h('td', {text: `${a.state === 'pending' ? 'expired' : a.state} · ${when(a.decided || a.expires)}`}), h('td', {text: a.actor || '—'}), h('td', {text: a.result || '—'}))),
  'No decided requests yet.'));
}

// ------------------------------------------------------------ editor
function sel(options, value, attrs) {
 return h('select', attrs || {}, options.map(([v, l]) => { const o = h('option', {value: String(v), text: l}); if (String(v) === String(value)) o.selected = true; return o; }));
}
function field(label, input) { return h('label', {class: 'au-field'}, h('span', {text: label}), input); }
function num(value, min, max) { return h('input', {type: 'number', min, max, step: 1, value: String(value)}); }
function daysPicker(days) {
 return h('span', {class: 'au-days'}, DAYS.map((d, i) => h('label', {}, h('input', {type: 'checkbox', value: String(i), checked: days.includes(i) || null}), d)));
}
const readDays = box => [...box.querySelectorAll('input:checked')].map(x => Number(x.value));
const groupOpts = (staticOnly) => S.groups.filter(g => !staticOnly || g.kind === 'static').map(g => [g.id, `${g.name} (${g.kind})`]);

function triggerForm(t) {
 const box = h('div', {class: 'au-inline'});
 const type = sel(Object.entries(TRIGGERS), t.type, {'aria-label': 'Trigger'});
 const parts = h('span', {class: 'au-inline'});
 const draw = () => {
  const k = type.value, c = k === t.type ? t : {};
  let get;
  if (k === 'incident') {
   const lvl = sel([['warning', 'warning or critical'], ['critical', 'critical']], c.min_level || 'warning'), text = h('input', {placeholder: 'Text it mentions (optional)', maxlength: 80, value: c.contains || ''});
   parts.replaceChildren(field('Severity', lvl), field('Mentions', text)); get = () => ({type: k, min_level: lvl.value, contains: text.value});
  } else if (k === 'metric') {
   const m = sel([['cpu', 'CPU'], ['memory', 'Memory'], ['disk', 'Fullest disk']], c.metric || 'cpu'), op = sel([['above', 'above'], ['below', 'below']], c.op || 'above'),
    v = num(c.value || 90, 1, 100), mins = num(c.minutes === undefined ? 10 : c.minutes, 0, 1440);
   parts.replaceChildren(field('Metric', m), field('Is', op), field('Percent', v), field('For minutes', mins));
   get = () => ({type: k, metric: m.value, op: op.value, value: Number(v.value), minutes: Number(mins.value)});
  } else if (k === 'device_joined') {
   const g = sel(groupOpts(false), c.group);
   parts.replaceChildren(S.groups.length ? field('Group', g) : h('span', {class: 'au-msg au-err', text: 'Create a device group first (Devices › Groups & tags).'})); get = () => ({type: k, group: Number(g.value)});
  } else if (k === 'schedule') {
   const every = sel([['daily', 'Daily'], ['hourly', 'Hourly']], c.every || 'daily'), at = h('input', {type: 'time', value: c.time || '08:00'}), days = daysPicker(c.days || [0, 1, 2, 3, 4, 5, 6]),
    g = sel([['', 'Once (no device)'], ...groupOpts(false)], c.group || '');
   parts.replaceChildren(field('Every', every), field('At', at), field('On', days), field('For', g));
   get = () => ({type: k, every: every.value, time: at.value, days: readDays(days), group: g.value ? Number(g.value) : null});
  } else {
   const lvl = sel([['critical', 'critical'], ['high', 'high or critical'], ['medium', 'medium or higher'], ['low', 'any level']], c.min_level || 'high'),
    kev = h('input', {type: 'checkbox', checked: c.kev_only || null});
   parts.replaceChildren(field('Risk', lvl), h('label', {class: 'au-check'}, kev, 'Known exploited only')); get = () => ({type: k, min_level: lvl.value, kev_only: kev.checked});
  }
  box.get = get;
 };
 type.addEventListener('change', draw); draw();
 box.append(field('When', type), parts);
 return box;
}
function condRow(c, list) {
 const row = h('div', {class: 'au-row'});
 const f = sel(Object.entries(CONDS), c.field || 'group', {'aria-label': 'Condition'});
 const parts = h('span', {class: 'au-inline'});
 const draw = () => {
  const k = f.value, same = k === c.field, op = sel(COND_OPS[k], same ? c.op : COND_OPS[k][0][0]);
  let input, read;
  if (k === 'group') { input = sel(groupOpts(false), same ? c.value : ''); read = () => Number(input.value); }
  else if (k === 'policy') { input = sel((S.policies || []).map(p => [String(p.id), p.name]), same ? String(c.value) : ''); read = () => Number(input.value); }   // HX POLICIES 1.0
  else if (k === 'platform') { input = sel([['windows', 'Windows'], ['linux', 'Linux']], same ? c.value : 'windows'); read = () => input.value; }
  else if (k === 'severity') { input = sel(SEVERITIES.map(s => [s, s]), same ? c.value : 'warning'); read = () => input.value; }
  else if (k === 'weekday') { input = daysPicker(same ? c.value : [0, 1, 2, 3, 4]); read = () => readDays(input); }
  else if (k === 'time') {
   const [a, b] = (same ? c.value : '08:00-18:00').split('-'); const x = h('input', {type: 'time', value: a}), y = h('input', {type: 'time', value: b});
   input = h('span', {class: 'au-inline'}, x, 'and', y); read = () => x.value + '-' + y.value;
  } else { input = h('input', {maxlength: k === 'tag' ? 32 : 64, placeholder: k === 'name' ? 'For example FS* or DC0?' : 'Tag', value: same ? c.value : ''}); read = () => input.value; }
  parts.replaceChildren(field('Is', op), field('Value', input));
  row.get = () => ({field: k, op: op.value, value: read()});
 };
 f.addEventListener('change', draw); draw();
 row.append(field('Condition', f), parts, h('button', {type: 'button', class: 'au-x', 'aria-label': 'Remove condition', text: '✕', onclick: () => { row.remove(); list.dispatchEvent(new Event('change')); }}));
 return row;
}
function actionRow(a, list) {
 const row = h('div', {class: 'au-row'});
 const type = sel(Object.entries(ACTIONS), a.type || 'notify', {'aria-label': 'Action'});
 const parts = h('span', {class: 'au-inline'});
 const draw = () => {
  const k = type.value, c = k === a.type ? a : {};
  if (k === 'notify') {
   const s = sel([['info', 'info'], ['warning', 'warning'], ['critical', 'critical']], c.severity || 'warning'), m = h('input', {maxlength: 300, placeholder: 'Extra text (optional)', value: c.message || ''});
   parts.replaceChildren(field('Severity', s), field('Message', m)); row.get = () => ({type: k, severity: s.value, message: m.value});
  } else if (k === 'incident') {
   const l = sel([['warning', 'warning'], ['critical', 'critical']], c.level || 'warning'); parts.replaceChildren(field('Level', l)); row.get = () => ({type: k, level: l.value});
  } else if (k === 'tag') {
   const t = h('input', {maxlength: 32, placeholder: 'Tag', value: c.tag || ''}); parts.replaceChildren(field('Tag', t)); row.get = () => ({type: k, tag: t.value});
  } else if (k === 'group') {
   const g = sel(groupOpts(true), c.group); parts.replaceChildren(groupOpts(true).length ? field('Group', g) : h('span', {class: 'au-msg au-err', text: 'No static group yet.'})); row.get = () => ({type: k, group: Number(g.value)});
  } else if (k === 'check') {
   const ch = sel([['device_health', 'Device health (Sentinel)'], ...S.probes.map(p => ['probe:' + p.id, 'Uptime probe: ' + p.name])], c.check === 'probe' ? 'probe:' + c.probe : 'device_health');
   parts.replaceChildren(field('Check', ch)); row.get = () => ch.value === 'device_health' ? {type: k, check: 'device_health'} : {type: k, check: 'probe', probe: ch.value.slice(6)};
  } else {
   const kind = sel(Object.entries(APPROVALS), c.kind || 'script'), more = h('span', {class: 'au-inline'}), exp = num(c.expires_hours || 24, 1, 168);
   const drawKind = async () => {
    if (kind.value === 'script') {
     more.replaceChildren(h('span', {class: 'au-msg', text: 'Loading scripts…'}));
     const list = await loadScripts();
     const s = sel(list.map(x => [x.id, `${x.name} (${x.shell === 'bash' ? 'Bash' : 'PowerShell'})`]), c.script), t = sel([60, 300, 600, 1800, 3600].map(x => [x, x / 60 + ' min']), c.timeout || 300);
     // HX SCRIPT LIBRARY 1.1.0: the newest version or the one saved now, and a value for each of its parameters.
     const ver = h('select', {}), vals = h('span', {class: 'au-inline'});
     const drawScript = () => {
      const x = list.find(y => y.id === s.value) || {params: []}, same = x.id === c.script;
      ver.replaceChildren(h('option', {value: '', text: 'Newest version'}), ...(x.version ? [h('option', {value: same && c.version ? c.version : x.version, text: `Always version ${same && c.version ? c.version : x.version}`})] : []));
      ver.value = same && c.version ? String(c.version) : '';
      vals.replaceChildren(...(x.params || []).map(p => {
       const old = same && c.params && p.name in c.params ? c.params[p.name] : p.default;
       let f;
       if (p.type === 'boolean') f = h('input', {type: 'checkbox'}), f.checked = old === true;
       else if (p.type === 'choice') f = sel([...(p.required ? [] : [['', '(none)']]), ...p.choices.map(v => [v, v])], old == null ? '' : old);
       else f = h('input', {type: p.type === 'integer' ? 'number' : 'text', value: old == null ? '' : String(old), placeholder: p.required ? 'Required' : ''});
       f.dataset.param = p.name; f.dataset.type = p.type;
       return field(p.label || p.name, f);
      }));
     };
     s.addEventListener('change', drawScript); drawScript();
     more.replaceChildren(list.length ? field('Script', s) : h('span', {class: 'au-msg au-err', text: 'No Script Library scripts yet.'}), field('Version', ver), field('Time limit', t), vals);
     more.get = () => {
      const params = {};
      for (const f of vals.querySelectorAll('[data-param]')) {
       if (f.dataset.type === 'boolean') params[f.dataset.param] = f.checked;
       else if (f.value.trim() === '') continue;
       else params[f.dataset.param] = f.dataset.type === 'integer' && /^-?\d+$/.test(f.value.trim()) ? Number(f.value.trim()) : f.value;
      }
      const out = {script: s.value, script_name: (list.find(x => x.id === s.value) || {}).name || '', timeout: Number(t.value), params};
      if (ver.value) out.version = Number(ver.value);
      return out;
     };
    } else if (kind.value === 'patch') {
     const r = sel([['never', 'Never restart'], ['if_required', 'Restart if required'], ['ring', 'As its ring says']], c.reboot || 'never');
     more.replaceChildren(field('Restart', r)); more.get = () => ({reboot: r.value});
    } else { more.replaceChildren(); more.get = () => ({}); }
   };
   kind.addEventListener('change', drawKind); drawKind();
   parts.replaceChildren(field('For', kind), more, field('Expires after hours', exp));
   row.get = () => Object.assign({type: k, kind: kind.value, expires_hours: Number(exp.value)}, more.get ? more.get() : {});
  }
 };
 type.addEventListener('change', draw); draw();
 row.append(field('Action', type), parts, h('button', {type: 'button', class: 'au-x', 'aria-label': 'Remove action', text: '✕', onclick: () => { row.remove(); list.dispatchEvent(new Event('change')); }}));
 return row;
}
function edit(w) {
 if (ro()) return;
 editing = w ? w.id : 'new';
 const d = w ? w.definition : {name: '', description: '', enabled: true, tz: localZone(), trigger: {type: 'incident', min_level: 'warning'}, conditions: [], match: 'all', actions: [{type: 'notify', severity: 'warning'}], cooldown: 60};
 const name = h('input', {maxlength: 60, value: d.name, placeholder: 'For example Disk almost full'}), desc = h('input', {maxlength: 300, value: d.description, placeholder: 'What it is for (optional)'});
 const enabled = h('input', {type: 'checkbox', checked: d.enabled || null}), tz = h('input', {maxlength: 64, value: d.tz || 'UTC'}), cool = num(d.cooldown, 0, 10080);
 const trig = triggerForm(d.trigger);
 const conds = h('div', {class: 'au-list'}), acts = h('div', {class: 'au-list'});
 const match = sel([['all', 'all of'], ['any', 'any of']], d.match);
 d.conditions.forEach(c => conds.append(condRow(c, conds)));
 d.actions.forEach(a => acts.append(actionRow(a, acts)));
 const addCond = h('button', {type: 'button', class: 'button secondary', text: 'Add condition', onclick: () => { if (conds.children.length < S.limits.conditions) conds.append(condRow({}, conds)); }});
 const addAct = h('button', {type: 'button', class: 'button secondary', text: 'Add action', onclick: () => { if (acts.children.length < S.limits.actions) acts.append(actionRow({type: 'notify'}, acts)); }});
 const msg = h('span', {class: 'au-msg', role: 'status'}), out = h('div', {class: 'au-sim'});
 const collect = () => ({name: name.value, description: desc.value, enabled: enabled.checked, tz: tz.value.trim() || 'UTC', trigger: trig.get(), match: match.value,
  conditions: [...conds.children].map(r => r.get()), actions: [...acts.children].map(r => r.get()), cooldown: Number(cool.value)});
 const close = () => { editing = null; render(); };
 const test = async () => {
  msg.textContent = 'Testing…'; msg.className = 'au-msg';
  try {
   const r = await post({action: 'simulate', workflow: collect()});
   msg.textContent = ''; out.replaceChildren(h('b', {text: r.matches ? `Right now this would act on ${r.matches} event${r.matches > 1 ? 's' : ''}:` : 'Nothing matches right now.'}),
    h('ul', {}, r.events.map(e => h('li', {text: (e.device ? e.device + ': ' : '') + e.title}))), h('div', {class: 'detail', text: 'A test changes nothing and sends nothing.'}));
  } catch (e) { msg.textContent = e.message; msg.className = 'au-msg au-err'; }
 };
 const form = h('form', {id: 'au-editor', class: 'panel au-editor', onsubmit: e => { e.preventDefault(); act(msg, {action: 'workflow_save', id: w ? w.id : undefined, workflow: collect()}, () => { editing = null; }); }},
  h('h3', {text: w ? 'Edit workflow' : 'New workflow'}),
  h('div', {class: 'au-inline'}, field('Name', name), field('Description', desc), field('Time zone', tz), h('label', {class: 'au-check'}, enabled, 'On')),
  h('h4', {text: 'Trigger'}), trig,
  h('h4', {}, 'Conditions (optional): ', match, ' these'), conds, addCond,
  h('h4', {text: 'Actions, in order'}), h('p', {class: 'detail', text: 'Results of a check, an incident or an approval request are added to a later notification. Scripts, patches and snapshots are only requested: an administrator approves each one.'}), acts, addAct,
  h('div', {class: 'au-inline'}, field('Quiet period per device (minutes)', cool)),
  h('div', {class: 'au-inline au-buttons'}, h('button', {type: 'submit', class: 'button', text: 'Save workflow'}), h('button', {type: 'button', class: 'button secondary', text: 'Test now', onclick: test}),
   h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: close}), msg), out);
 $('au-editor-slot').replaceChildren(form);
 form.scrollIntoView({block: 'start', behavior: 'smooth'});
 name.focus();
}

// ------------------------------------------------------------ wiring
function visible() { return location.hash === '#automation'; }
function tick() { if (visible() && !document.hidden) load(); }
window.addEventListener('hashchange', () => { if (visible()) load(); });
document.addEventListener('visibilitychange', tick);
window.addEventListener('hx-role', () => render());
clearInterval(timer); timer = setInterval(tick, 30000);
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', () => { if (visible()) load(); else render(); }); else if (visible()) load(); else render();
})();
