/* HX AUTOMATION 1.0: Automation › Workflows (#automation).
 * Workflows: a trigger (incident, metric threshold, device joins a group, schedule, new vulnerability finding),
 * conditions and up to five actions (notify, open an incident, tag, add to a group, read-only check, approval request).
 * An approval request runs only when an administrator clicks Approve: the browser then starts it through the same Script
 * Library, Patch management or Proxmox call as those pages, with this administrator's session, and reports the outcome
 * back. HX SMART ALERTING 1.0: auto-fix playbooks (restart a service, run a script, clean up temporary files, then check
 * that the problem is gone) run on the server: after an approval, or at once when the playbook is automatic and an
 * administrator turned auto-fix on for the server.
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
 schedule: 'On a schedule', vulnerability: 'A new vulnerability finding', event: 'Something happens on the server'};
// HX AUTOMATION 1.1: server events (the same ones webhooks send) that can start a workflow
const EVENTS = {'device.offline': 'A device goes offline', 'device.enrolled': 'A new device enrolls', 'patch_run.finished': 'A patch run finishes',
 'help.requested': 'A user asks for help', 'certificate.expiring': 'A certificate is about to expire', 'certificate.failed': 'A certificate renewal or install fails',
 'av.detection': 'HyperX Anti-Virus finds a threat'};
const ACTIONS = {notify: 'Send a notification', incident: 'Open an incident', tag: 'Tag the device', group: 'Add the device to a static group',
 check: 'Run a read-only check', approval: 'Ask an administrator to approve…', playbook: 'Run an auto-fix playbook', ticket: 'Open a ticket'};
// HX AUTOMATION 1.1: ready-made workflows. Choosing one fills in the editor; nothing is saved until Save workflow.
const TEMPLATES = [
 {name: 'Device offline: ticket and notice', description: 'Open a ticket and tell the team when a device goes offline.',
  trigger: {type: 'event', event: 'device.offline'}, actions: [{type: 'ticket', priority: 'high', subject: ''}, {type: 'notify', severity: 'warning', message: ''}], cooldown: 240},
 {name: 'Patch run failed', description: 'Tell the team when a patch run fails, with the device health.',
  trigger: {type: 'event', event: 'patch_run.finished', failed_only: true}, actions: [{type: 'check', check: 'device_health'}, {type: 'notify', severity: 'warning', message: ''}], cooldown: 60},
 {name: 'Certificate about to expire', description: 'A critical notice when a certificate is close to its end date.',
  trigger: {type: 'event', event: 'certificate.expiring'}, actions: [{type: 'notify', severity: 'critical', message: 'Renew or replace this certificate.'}], cooldown: 1440},
 {name: 'Threat found by Anti-Virus', description: 'A critical incident and a ticket for every HyperX Anti-Virus detection.',
  trigger: {type: 'event', event: 'av.detection'}, actions: [{type: 'incident', level: 'critical'}, {type: 'ticket', priority: 'urgent', subject: ''}, {type: 'notify', severity: 'critical', message: ''}], cooldown: 60},
 {name: 'Help request becomes a ticket', description: 'Every help request from the HyperX Help app opens a ticket.',
  trigger: {type: 'event', event: 'help.requested'}, actions: [{type: 'ticket', priority: 'normal', subject: ''}], cooldown: 0},
 {name: 'New device enrolled', description: 'Tag new devices so someone reviews them, and tell the team.',
  trigger: {type: 'event', event: 'device.enrolled'}, actions: [{type: 'tag', tag: 'new'}, {type: 'notify', severity: 'info', message: ''}], cooldown: 0},
 {name: 'Disk almost full', description: 'The fullest disk stays above 90% for 30 minutes.',
  trigger: {type: 'metric', metric: 'disk', op: 'above', value: 90, minutes: 30}, actions: [{type: 'check', check: 'device_health'}, {type: 'notify', severity: 'warning', message: ''}], cooldown: 720},
 {name: 'Known exploited vulnerability', description: 'Ask to install updates when a known exploited vulnerability shows up on a device.',
  trigger: {type: 'vulnerability', min_level: 'high', kev_only: true}, actions: [{type: 'approval', kind: 'patch', reboot: 'never', expires_hours: 48}, {type: 'notify', severity: 'critical', message: ''}], cooldown: 1440},
];
const CONDS = {group: 'Device group', tag: 'Device tag', platform: 'Platform', name: 'Device name', severity: 'Severity', time: 'Time of day', weekday: 'Weekday', policy: 'Policy'};
const COND_OPS = {group: [['in', 'is in'], ['not_in', 'is not in']], tag: [['has', 'has'], ['lacks', 'does not have']], platform: [['is', 'is'], ['is_not', 'is not']],
 name: [['matches', 'matches'], ['not_matches', 'does not match']], severity: [['at_least', 'is at least']], time: [['between', 'is between']], weekday: [['in', 'is one of']], policy: [['in', 'covers the device'], ['not_in', 'does not cover the device']]};
const APPROVALS = {script: 'Run a Script Library script', patch: 'Install approved updates (Patch management)', snapshot: 'Take a Proxmox snapshot'};
const DONE = {notify: 'Notification', incident: 'Incident', tag: 'Tag', group: 'Group', check: 'Check', approval: 'Approval request', playbook: 'Auto-fix'};
const STEPS = {service_restart: 'Restart a service', script: 'Run a Script Library script', disk_cleanup: 'Clean up temporary files', wait: 'Wait'};
const FIX_STATES = {approval: ['warning', 'waiting for approval'], queued: ['warning', 'queued'], running: ['warning', 'running'], verifying: ['warning', 'checking the result'],
 ran: ['warning', 'checking the result'], steps_failed: ['critical', 'step failed'], fixed: ['healthy', 'fixed'], done: ['healthy', 'done'], not_fixed: ['critical', 'not fixed'],
 failed: ['critical', 'failed'], rejected: ['', 'rejected'], expired: ['', 'expired'], cancelled: ['', 'cancelled']};
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const SEVERITIES = ['info', 'low', 'medium', 'warning', 'high', 'critical'];
let S = null, failed = false, loading = null, editing = null, editingBook = null, scripts = null, timer = 0;
const ro = () => !S || S.read_only === true || (typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true);
const when = t => t ? new Date(t * 1000).toLocaleString([], {month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'}) : '—';
const groupName = id => ((S && S.groups.find(g => g.id === id)) || {}).name || 'group ' + id;
const probeName = id => ((S && S.probes.find(p => p.id === id)) || {}).name || 'probe ' + id;
const bookName = id => (((S && S.playbooks || []).find(b => b.id === id) || {}).definition || {}).name || 'playbook ' + id;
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
 if (t.type === 'event') return t.event === 'patch_run.finished' ? (t.failed_only === false ? 'A patch run finishes' : 'A patch run fails') : (EVENTS[t.event] || t.event);
 if (t.type === 'vulnerability') return `New ${t.min_level}${t.min_level === 'critical' ? '' : ' or higher'} finding` + (t.kev_only ? ', known exploited only' : '');
 return t.type;
}
function stepText(x) {
 if (x.type === 'service_restart') return `restart ${x.service}`;
 if (x.type === 'script') return `run “${x.script_name || x.script}”`;
 if (x.type === 'disk_cleanup') return `clean temporary files older than ${x.days} days`;
 return `wait ${x.minutes} min`;
}
function actionText(a) {
 if (a.type === 'notify') return `Notify (${a.severity})`;
 if (a.type === 'incident') return `Open a ${a.level} incident`;
 if (a.type === 'tag') return `Tag “${a.tag}”`;
 if (a.type === 'group') return `Add to ${groupName(a.group)}`;
 if (a.type === 'check') return a.check === 'probe' ? `Run probe ${probeName(a.probe)}` : 'Check device health';
 if (a.type === 'playbook') return `Auto-fix: ${bookName(a.playbook)}`;
 if (a.type === 'ticket') return `Open a ${a.priority} ticket` + (a.subject ? ` “${a.subject}”` : '');
 return 'Approval: ' + ({script: `script ${a.script_name || a.script}`, patch: 'install updates', snapshot: 'snapshot'}[a.kind]);
}
function approvalText(a) {
 const p = a.params || {};
 if (a.kind === 'script') return `Run the script “${p.script_name || p.script}”${p.version ? ' version ' + p.version : ''} on ${a.device} (time limit ${Math.round((p.timeout || 300) / 60)} min)` +
  (p.params && Object.keys(p.params).length ? ' with ' + Object.entries(p.params).map(([k, v]) => `${k} = ${String(v).slice(0, 60)}`).join(', ') : '');
 if (a.kind === 'patch') return `Install the approved pending updates on ${a.device} (restart: ${({never: 'never', if_required: 'if required', ring: 'as its ring says'})[p.reboot] || 'never'})`;
 if (a.kind === 'playbook') {
  const f = ((S && S.fixes) || []).find(x => x.id === p.fix), b = ((S && S.playbooks) || []).find(x => x.id === p.playbook);
  return `Run the auto-fix playbook “${p.playbook_name || bookName(p.playbook)}” on ${a.device}` + (b ? ': ' + b.definition.steps.map(stepText).join(' → ') : '') + (f && f.state !== 'approval' ? ` (${(FIX_STATES[f.state] || ['', f.state])[1]})` : '');
 }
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
 if (a.kind === 'playbook') {   // the server runs it (hyperx-rmm-autofix.timer), exactly as the request shows it
  msg.textContent = 'Approved. The server starts the playbook within a minute; follow it under Auto-fix runs.'; msg.className = 'au-msg au-ok';
  setTimeout(load, 1500); return;
 }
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
 if ((editing && root.querySelector('#au-editor')) || (editingBook && root.querySelector('#au-book-editor'))) { renderLists(); return; }   // keep a form someone is filling in
 const admin = !ro();
 const on = S.workflows.filter(w => w.enabled).length, open = S.incidents.filter(i => !i.closed).length;
 root.replaceChildren(
  h('div', {class: 'kpis au-kpis'}, kpi('Workflows on', on, `${S.workflows.length} saved`), kpi('Waiting for approval', S.approvals.length, 'Scripts, patches and snapshots'),
   kpi('Open automation incidents', open, 'Also in Sentinel'), kpi('Runs, last 7 days', S.workflows.reduce((n, w) => n + w.runs_7d, 0), 'Every run is in the audit log')),
  h('p', {class: 'muted', text: 'Workflows notify, open incidents, tag devices, run read-only checks, ask for approval and start auto-fix playbooks. A script, patch install or snapshot runs only when an administrator approves it here. A playbook runs by itself only when it is automatic and auto-fix is turned on below.'}),
  h('div', {class: 'sectionhead'}, h('h2', {text: 'Waiting for approval'}), h('span', {text: 'Approving starts it with your account, exactly as on its own page'})),
  h('div', {id: 'au-approvals'}),
  h('div', {class: 'sectionhead'}, h('h2', {text: 'Workflows'}), admin ? h('span', {class: 'au-inline'}, templatePicker(), h('button', {type: 'button', class: 'button', 'data-hx-change': true, text: 'New workflow', onclick: () => edit(null)})) : h('span', {text: ''})),
  h('div', {id: 'au-editor-slot'}),
  h('div', {id: 'au-workflows', class: 'panel'}),
  h('div', {class: 'sectionhead'}, h('h2', {text: 'Auto-fix playbooks'}), admin ? h('button', {type: 'button', class: 'button', 'data-hx-change': true, text: 'New playbook', onclick: () => editBook(null)}) : h('span', {text: ''})),
  h('div', {id: 'au-autofix', class: 'panel au-autofix'}),
  h('div', {id: 'au-book-slot'}),
  h('div', {id: 'au-books', class: 'panel'}),
  h('div', {class: 'sectionhead'}, h('h2', {text: 'Auto-fix runs'}), h('span', {text: 'Most recent 100 · steps, the check afterwards and escalation'})),
  h('div', {id: 'au-fixes', class: 'panel'}),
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
 const af = $('au-autofix'), on = !!(S.autofix && S.autofix.enabled);
 if (af) {
  const msg = h('span', {class: 'au-msg', role: 'status'});
  af.replaceChildren(h('div', {class: 'au-inline'}, h('span', {class: 'au-pill au-' + (on ? 'warning' : 'healthy'), text: on ? 'Auto-fix on' : 'Auto-fix off'}),
   h('span', {class: 'detail', text: on ? `Automatic playbooks run without asking${S.autofix.by ? ` (turned on by ${String(S.autofix.by).split(' @ ')[0]} ${when(S.autofix.at)})` : ''}. Every run is in the audit log and the Script Library history.`
    : 'Automatic playbooks ask for approval like any other playbook until auto-fix is turned on.'}),
   admin ? (on ? h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'Turn auto-fix off', onclick: () => act(msg, {action: 'autofix_switch', enabled: false})})
    : confirmButton('Turn auto-fix on', () => act(msg, {action: 'autofix_switch', enabled: true}))) : null, msg));
 }
 const books = $('au-books');
 if (books) books.replaceChildren(table(['Playbook', 'Steps', 'Then', 'Last 7 days', ''], (S.playbooks || []).map(b => {
  const d = b.definition, msg = h('span', {class: 'au-msg', role: 'status'});
  return h('tr', {}, h('td', {}, h('b', {text: d.name}), h('div', {class: 'detail', text: `${d.mode === 'automatic' ? (on ? 'Automatic' : 'Automatic (asks while auto-fix is off)') : 'Asks for approval'} · ${d.platform === 'any' ? 'Windows and Linux' : d.platform === 'windows' ? 'Windows' : 'Linux'} · at most ${d.max_runs}× per device a day`}),
    d.description ? h('div', {class: 'detail', text: d.description}) : null),
   h('td', {text: d.steps.map(stepText).join(' → ')}),
   h('td', {text: (d.verify_minutes ? `Check after ${d.verify_minutes} min` : 'No check') + (d.escalate !== 'off' ? `; if not fixed: ${d.escalate} notice` : '') + (d.escalate_incident ? ' and an incident' : '')}),
   h('td', {text: `${b.runs_7d} run${b.runs_7d === 1 ? '' : 's'}, ${b.fixed_7d} fixed`}),
   h('td', {class: 'au-rowact'}, admin ? [h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'Edit', onclick: () => editBook(b)}),
    confirmButton('Delete', () => act(msg, {action: 'playbook_delete', id: b.id})), msg] : null));
 }), 'No playbooks yet.' + (admin ? ' Choose New playbook, then add “Run an auto-fix playbook” to a workflow.' : '')));
 const fixes = $('au-fixes');
 if (fixes) fixes.replaceChildren(table(['Time', 'Playbook', 'Device', 'Why', 'Steps', 'Result', ''], (S.fixes || []).map(f => {
  const [tone, label] = FIX_STATES[f.state] || ['', f.state], msg = h('span', {class: 'au-msg', role: 'status'});
  return h('tr', {}, h('td', {text: when(f.created)}), h('td', {}, f.name, h('div', {class: 'detail', text: f.wname ? 'from ' + f.wname : ''})), h('td', {text: f.device}),
   h('td', {class: 'detail', text: f.reason}),
   h('td', {}, (f.steps || []).map(x => h('div', {class: 'detail', text: `${x.label}: ${x.state}${x.message ? ' · ' + x.message : ''}`}))),
   h('td', {}, h('span', {class: 'au-pill' + (tone ? ' au-' + tone : ''), text: label}), f.result ? h('div', {class: 'detail', text: f.result}) : null),
   h('td', {}, admin && (f.state === 'approval' || f.state === 'queued') ? [h('button', {type: 'button', class: 'button secondary', 'data-hx-change': true, text: 'Cancel', onclick: () => act(msg, {action: 'fix_cancel', id: f.id})}), msg] : null));
 }), 'No auto-fix runs yet.'));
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
  } else if (k === 'event') {
   const ev = sel(Object.entries(EVENTS), c.event || 'device.offline'), failed = h('input', {type: 'checkbox', checked: c.failed_only === false ? null : true}),
    only = h('label', {class: 'au-check'}, failed, 'Only failed runs');
   const show = () => { only.hidden = ev.value !== 'patch_run.finished'; };
   ev.addEventListener('change', show); show();
   parts.replaceChildren(field('Event', ev), only);
   get = () => ev.value === 'patch_run.finished' ? {type: k, event: ev.value, failed_only: failed.checked} : {type: k, event: ev.value};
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
  } else if (k === 'ticket') {
   const p = sel([['low', 'low'], ['normal', 'normal'], ['high', 'high'], ['urgent', 'urgent']], c.priority || 'normal'),
    subj = h('input', {maxlength: 120, placeholder: 'Subject (default: what happened)', value: c.subject || ''});
   parts.replaceChildren(field('Priority', p), field('Subject', subj)); row.get = () => ({type: k, priority: p.value, subject: subj.value});
  } else if (k === 'playbook') {
   const books = (S.playbooks || []).map(b => [b.id, `${b.definition.name} (${b.definition.mode === 'automatic' ? 'automatic' : 'asks first'})`]), b = sel(books, c.playbook);
   parts.replaceChildren(books.length ? field('Playbook', b) : h('span', {class: 'au-msg au-err', text: 'No playbook yet: add one under Auto-fix playbooks.'})); row.get = () => ({type: k, playbook: Number(b.value)});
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
function templatePicker() {
 const pick = sel([['', 'Start from a template…'], ...TEMPLATES.map((t, i) => [String(i), t.name])], '', {'aria-label': 'Workflow template'});
 pick.addEventListener('change', () => { const t = TEMPLATES[Number(pick.value)]; if (pick.value !== '' && t) edit(null, t); pick.value = ''; });
 return pick;
}
function edit(w, template) {
 if (ro()) return;
 editing = w ? w.id : 'new';
 const blank = {name: '', description: '', enabled: true, tz: localZone(), trigger: {type: 'incident', min_level: 'warning'}, conditions: [], match: 'all', actions: [{type: 'notify', severity: 'warning'}], cooldown: 60};
 const d = w ? w.definition : template ? JSON.parse(JSON.stringify({...blank, ...template})) : blank;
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
   msg.textContent = ''; out.replaceChildren(h('b', {text: r.note || (r.matches ? `Right now this would act on ${r.matches} event${r.matches > 1 ? 's' : ''}:` : 'Nothing matches right now.')}),
    h('ul', {}, r.events.map(e => h('li', {text: (e.device ? e.device + ': ' : '') + e.title}))), h('div', {class: 'detail', text: 'A test changes nothing and sends nothing.'}));
  } catch (e) { msg.textContent = e.message; msg.className = 'au-msg au-err'; }
 };
 const form = h('form', {id: 'au-editor', class: 'panel au-editor', onsubmit: e => { e.preventDefault(); act(msg, {action: 'workflow_save', id: w ? w.id : undefined, workflow: collect()}, () => { editing = null; }); }},
  h('h3', {text: w ? 'Edit workflow' : 'New workflow'}),
  h('div', {class: 'au-inline'}, field('Name', name), field('Description', desc), field('Time zone', tz), h('label', {class: 'au-check'}, enabled, 'On')),
  h('h4', {text: 'Trigger'}), trig,
  h('h4', {}, 'Conditions (optional): ', match, ' these'), conds, addCond,
  h('h4', {text: 'Actions, in order'}), h('p', {class: 'detail', text: 'Results of a check, an incident, an approval request or a playbook start are added to a later notification. Scripts, patches and snapshots are only requested: an administrator approves each one. A playbook runs by itself only when it is automatic and auto-fix is on.'}), acts, addAct,
  h('div', {class: 'au-inline'}, field('Quiet period per device (minutes)', cool)),
  h('div', {class: 'au-inline au-buttons'}, h('button', {type: 'submit', class: 'button', text: 'Save workflow'}), h('button', {type: 'button', class: 'button secondary', text: 'Test now', onclick: test}),
   h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: close}), msg), out);
 $('au-editor-slot').replaceChildren(form);
 form.scrollIntoView({block: 'start', behavior: 'smooth'});
 name.focus();
}

// ------------------------------------------------------------ playbook editor
function stepRow(x, list) {
 const row = h('div', {class: 'au-row'});
 const type = sel(Object.entries(STEPS), x.type || 'service_restart', {'aria-label': 'Step'});
 const parts = h('span', {class: 'au-inline'});
 const draw = async () => {
  const k = type.value, c = k === x.type ? x : {};
  if (k === 'service_restart') {
   const n = h('input', {maxlength: 96, placeholder: 'For example Spooler or nginx', value: c.service || ''});
   parts.replaceChildren(field('Service', n)); row.get = () => ({type: k, service: n.value.trim()});
  } else if (k === 'disk_cleanup') {
   const d = num(c.days || 7, 1, 90);
   parts.replaceChildren(field('Files older than (days)', d), h('span', {class: 'detail', text: 'Windows: Windows and user temp folders. Linux: /tmp, /var/tmp, old journal and package caches.'}));
   row.get = () => ({type: k, days: Number(d.value)});
  } else if (k === 'wait') {
   const m = num(c.minutes || 2, 1, 10); parts.replaceChildren(field('Minutes', m)); row.get = () => ({type: k, minutes: Number(m.value)});
  } else {
   parts.replaceChildren(h('span', {class: 'au-msg', text: 'Loading scripts…'}));
   const list = await loadScripts();
   const sc = sel(list.map(s => [s.id, `${s.name} (${s.shell === 'bash' ? 'Bash' : 'PowerShell'})`]), c.script), t = sel([60, 300, 600, 1800, 3600].map(v => [v, v / 60 + ' min']), c.timeout || 300);
   parts.replaceChildren(list.length ? field('Script', sc) : h('span', {class: 'au-msg au-err', text: 'No Script Library scripts yet.'}), field('Time limit', t));
   row.get = () => ({type: k, script: sc.value, script_name: (list.find(s => s.id === sc.value) || {}).name || '', timeout: Number(t.value)});
  }
 };
 type.addEventListener('change', draw); draw();
 row.append(field('Step', type), parts, h('button', {type: 'button', class: 'au-x', 'aria-label': 'Remove step', text: '✕', onclick: () => row.remove()}));
 return row;
}
function editBook(b) {
 if (ro()) return;
 editingBook = b ? b.id : 'new';
 const d = b ? b.definition : {name: '', description: '', mode: 'approval', platform: 'any', steps: [{type: 'service_restart', service: ''}], verify_minutes: 10, max_runs: 3,
  escalate: 'critical', escalate_incident: true, notify_fixed: false};
 const name = h('input', {maxlength: 60, value: d.name, placeholder: 'For example Restart the print spooler'}), desc = h('input', {maxlength: 300, value: d.description, placeholder: 'What it fixes (optional)'});
 const mode = sel([['approval', 'Ask for approval every time'], ['automatic', 'Run automatically (when auto-fix is on)']], d.mode),
  plat = sel([['any', 'Windows and Linux'], ['windows', 'Windows only'], ['linux', 'Linux only']], d.platform);
 const steps = h('div', {class: 'au-list'});
 d.steps.forEach(x => steps.append(stepRow(x, steps)));
 const addStep = h('button', {type: 'button', class: 'button secondary', text: 'Add step', onclick: () => { if (steps.children.length < S.limits.steps) steps.append(stepRow({type: 'service_restart'}, steps)); }});
 const verify = num(d.verify_minutes, 0, 120), runs = num(d.max_runs, 1, 10), esc = sel([['critical', 'a critical notice'], ['warning', 'a warning notice'], ['off', 'no notice']], d.escalate);
 const inc = h('input', {type: 'checkbox', checked: d.escalate_incident || null}), fixedN = h('input', {type: 'checkbox', checked: d.notify_fixed || null});
 const msg = h('span', {class: 'au-msg', role: 'status'});
 const collect = () => ({name: name.value, description: desc.value, mode: mode.value, platform: plat.value, steps: [...steps.children].map(r => r.get()),
  verify_minutes: Number(verify.value), max_runs: Number(runs.value), escalate: esc.value, escalate_incident: inc.checked, notify_fixed: fixedN.checked});
 const close = () => { editingBook = null; render(); };
 const form = h('form', {id: 'au-book-editor', class: 'panel au-editor', onsubmit: e => { e.preventDefault(); act(msg, {action: 'playbook_save', id: b ? b.id : undefined, playbook: collect()}, () => { editingBook = null; }); }},
  h('h3', {text: b ? 'Edit playbook' : 'New auto-fix playbook'}),
  h('div', {class: 'au-inline'}, field('Name', name), field('Description', desc), field('Runs', mode), field('For', plat)),
  h('h4', {text: 'Steps, in order'}), h('p', {class: 'detail', text: 'Steps run on the device through the Script Library (operator “Auto-fix: <playbook>”). The first step that fails stops the rest. The agent and SSH services cannot be restarted.'}), steps, addStep,
  h('h4', {text: 'Afterwards'}),
  h('div', {class: 'au-inline'}, field('Check that the problem is gone after (minutes, 0 = no check)', verify), field('Runs per device in 24 hours', runs)),
  h('div', {class: 'au-inline'}, field('If it did not help, send', esc), h('label', {class: 'au-check'}, inc, 'and open an automation incident'), h('label', {class: 'au-check'}, fixedN, 'Send an info notice when it fixed the problem')),
  h('p', {class: 'detail', text: 'The check looks at what started the workflow: the Sentinel incident must be resolved, or the metric back under its threshold.'}),
  h('div', {class: 'au-inline au-buttons'}, h('button', {type: 'submit', class: 'button', text: 'Save playbook'}), h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: close}), msg));
 $('au-book-slot').replaceChildren(form);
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
