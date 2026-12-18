/* HX API ACCESS 1.1.0: Administration › API & webhooks (#api).
 * Approval requests sent by API tokens, the tokens themselves and outbound webhook receivers. HyperX Command (root)
 * keeps them: GET/POST /updates/command/api-access/api/*. A token's secret and a receiver's signing secret are shown
 * once, right after they are made, and never again. Read-only users see everything; the change controls carry
 * data-hx-change (hidden by the shared Read-only view) and Command refuses their changes anyway. */
(() => {
'use strict';
const root = document.getElementById('ax-root'), live = document.getElementById('ax-live');
if (!root) return;
const API = '/updates/command/api-access/api/', H = {'X-HX-Api': '1'};
const KIND = {'patch.approve': 'Approve updates', 'patch.install': 'Install approved updates', 'patch.reboot': 'Restart a device'};
const EVENT = {'incident.opened': 'Incident opened', 'incident.changed': 'Incident severity changed', 'incident.resolved': 'Incident resolved',
 'alert.acknowledged': 'Alert acknowledged', 'device.offline': 'Device went offline', 'device.online': 'Device back online',
 'device.enrolled': 'Device enrolled', 'device.removed': 'Device removed',
 'finding.opened': 'New vulnerability finding', 'finding.resolved': 'Vulnerability finding resolved', 'patch_run.queued': 'Patch run queued',
 'patch_run.finished': 'Patch run finished', 'approval.requested': 'API approval requested', 'help.requested': 'Help request from a device user',
 'certificate.expiring': 'Certificate expires soon', 'certificate.renewed': 'Certificate issued or renewed', 'certificate.deployed': 'Certificate installed on a device',
 'certificate.failed': 'Certificate renewal or install failed'};
// HX API ACCESS 1.1.0: the read endpoints, shown under API tokens (docs/API.md has the details).
const ENDPOINTS = [['GET /api/v1/devices', 'Devices with their client, groups, tags and custom fields'], ['GET /api/v1/devices/{name}', 'One device'],
 ['GET /api/v1/devices/{name}/inventory', 'Its software inventory'], ['GET /api/v1/devices/{name}/alerts', 'Its open alerts'],
 ['GET /api/v1/alerts', 'Open alerts, as on the Alerts page (level, device, acknowledged)'], ['GET /api/v1/clients', 'Clients and sites with their devices'],
 ['GET /api/v1/groups', 'Device groups with their members'], ['GET /api/v1/incidents', 'Open incidents and recent changes'],
 ['GET /api/v1/vulnerabilities', 'Open CVE findings'], ['GET /api/v1/patches', 'Pending updates and patch runs'],
 ['POST /api/v1/requests', 'Ask for an action an administrator approves here']];
let S = null, busy = false, shown = null, editing = null;
const ro = () => typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true;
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
const when = t => t ? new Date(t * 1000).toLocaleString() : '—';
const groupName = id => ((S.groups || []).find(g => g.id === id) || {}).name || '#' + id;
const clientName = id => ((S.clients || []).find(c => c.id === id) || {}).name || '#' + id;
const scopeText = s => s && s.all ? 'Every device' : s && s.clients ? 'Clients: ' + s.clients.map(clientName).join(', ') : 'Groups: ' + ((s && s.groups) || []).map(groupName).join(', ');
async function call(path, body) {
 const r = await fetch(API + path, {method: body ? 'POST' : 'GET', cache: 'no-store', credentials: 'same-origin',
  headers: body ? {...H, 'Content-Type': 'application/json'} : H, body: body ? JSON.stringify(body) : undefined});
 let d = {};
 try { d = await r.json(); } catch { d = {}; }
 if (!r.ok) throw new Error(d.error || ('HTTP ' + r.status));
 return d;
}
function say(text, state) { live.textContent = text; live.dataset.state = state || ''; }
async function load() {
 if (busy) return;
 busy = true;
 try { S = await call('state'); render(); say(S.pending ? S.pending + ' waiting for approval' : 'No requests waiting', S.pending ? 'warn' : 'good'); }
 catch (e) { say('Unavailable: ' + e.message, 'bad'); }
 finally { busy = false; }
}
async function act(path, body, done) {
 try { const r = await call(path, body); if (done) done(r); await load(); }
 catch (e) { say(e.message, 'bad'); }
}
function secretBox(title, value, note) {
 const input = h('input', {type: 'text', readonly: true, value, class: 'ax-secret', 'aria-label': title, spellcheck: 'false'});
 return h('div', {class: 'ax-once', role: 'alert'}, h('strong', {text: title}), h('p', {text: note}),
  h('div', {class: 'ax-row'}, input, h('button', {type: 'button', class: 'button secondary', text: 'Copy', onclick: () => { input.select(); navigator.clipboard && navigator.clipboard.writeText(value); }}),
   h('button', {type: 'button', class: 'button secondary', text: 'I have saved it', onclick: () => { shown = null; render(); }})));
}
function scopePicker(prefix, scope) {
 const all = !scope || scope.all, picked = new Set((scope && scope.groups) || []);
 const groups = S.groups || [], clients = S.clients || [], pickedClients = new Set((scope && scope.clients) || []);   // HX CLIENTS 1.0
 return h('fieldset', {class: 'ax-scope'}, h('legend', {text: 'Devices'}),
  h('label', {class: 'ax-check'}, h('input', {type: 'radio', name: prefix + '-scope', value: 'all', checked: all}), ' Every device'),
  h('label', {class: 'ax-check'}, h('input', {type: 'radio', name: prefix + '-scope', value: 'groups', checked: !all && !(scope && scope.clients), disabled: !groups.length}), ' Only these device groups'),
  groups.length ? h('div', {class: 'ax-groups'}, groups.map(g => h('label', {class: 'ax-check'},
   h('input', {type: 'checkbox', 'data-group': g.id, checked: picked.has(g.id)}), ' ' + g.name + ' (' + g.members + ')')))
   : h('p', {class: 'muted', text: 'No device groups yet. Make them in Devices › Groups & tags to limit a token or receiver to some devices.'}),
  clients.length > 1 ? [h('label', {class: 'ax-check'}, h('input', {type: 'radio', name: prefix + '-scope', value: 'clients', checked: !!(scope && scope.clients)}), ' Only these clients'),
   h('div', {class: 'ax-groups'}, clients.map(c => h('label', {class: 'ax-check'},
    h('input', {type: 'checkbox', 'data-client': c.id, checked: pickedClients.has(c.id)}), ' ' + c.name + ' (' + c.members + ')')))] : null);
}
function readScope(form, prefix) {
 const kind = form.querySelector(`input[name="${prefix}-scope"]:checked`).value;
 if (kind === 'all') return {all: true};
 if (kind === 'clients') return {clients: [...form.querySelectorAll('[data-client]:checked')].map(i => Number(i.dataset.client))};
 return {groups: [...form.querySelectorAll('[data-group]:checked')].map(i => Number(i.dataset.group))};
}
function requestsPanel() {
 const pending = S.requests.filter(r => r.state === 'pending');
 const card = r => h('div', {class: 'ax-request'},
  h('div', {class: 'ax-row ax-between'}, h('strong', {text: KIND[r.kind] || r.kind}), h('span', {class: 'muted', text: 'Asked ' + when(r.created) + ' by token ' + r.token_name + ' from ' + r.client})),
  h('div', {text: 'Devices: ' + (r.hosts.join(', ') || '—')}),
  r.kind === 'patch.approve' ? h('div', {class: 'muted', text: r.params.ids.length + ' update(s): ' + r.params.ids.map(i => i.slice(0, 8)).join(', ')}) : null,
  r.kind === 'patch.install' ? h('div', {class: 'muted', text: (r.params.updates ? r.params.updates.length + ' chosen update(s)' : 'Every approved pending update') + ', restart: ' + ({ring: 'as the ring says', if_required: 'if required', never: 'never'}[r.params.reboot] || r.params.reboot)}) : null,
  r.reason ? h('div', {class: 'ax-reason', text: 'Reason: ' + r.reason}) : null,
  h('div', {class: 'ax-row', 'data-hx-change': ''},
   h('input', {type: 'text', placeholder: 'Note (optional)', maxlength: '300', class: 'ax-note', 'aria-label': 'Note for this decision'}),
   h('button', {type: 'button', class: 'button', text: 'Approve and run', onclick: e => { const n = e.target.parentNode.querySelector('.ax-note').value; act('decide', {id: r.id, approve: true, note: n}, x => say(x.state === 'failed' ? 'Approved, but Patch management refused it: ' + ((x.result || {}).error || '') : 'Approved: ' + (KIND[r.kind] || r.kind) + ' runs as you', x.state === 'failed' ? 'bad' : 'good')); }}),
   h('button', {type: 'button', class: 'button secondary', text: 'Reject', onclick: e => { const n = e.target.parentNode.querySelector('.ax-note').value; act('decide', {id: r.id, approve: false, note: n}); }})));
 const history = S.requests.filter(r => r.state !== 'pending').slice(0, 30);
 return [h('div', {class: 'sectionhead'}, h('h2', {text: 'Waiting for approval'}), h('span', {text: 'Actions API tokens asked for. Nothing runs until an administrator approves it here; it then runs as that administrator.'})),
  h('div', {class: 'panel'}, pending.length ? pending.map(card) : h('p', {class: 'muted', text: 'No requests are waiting.'})),
  history.length ? h('details', {class: 'panel ax-history'}, h('summary', {text: 'Decided requests (' + history.length + ')'}),
   h('table', {}, h('thead', {}, h('tr', {}, ['Asked', 'Action', 'Devices', 'Token', 'Result', 'Decided by'].map(t => h('th', {text: t})))),
    h('tbody', {}, history.map(r => h('tr', {}, h('td', {text: when(r.created)}), h('td', {text: KIND[r.kind] || r.kind}), h('td', {text: r.hosts.join(', ')}),
     h('td', {text: r.token_name}), h('td', {text: r.state + (r.result && r.result.error ? ': ' + r.result.error : '') + (r.note ? ' (' + r.note + ')' : '')}), h('td', {text: r.decided_by || '—'})))))) : null];
}
function tokensPanel() {
 const form = h('form', {class: 'ax-form', 'data-hx-change': '', onsubmit: e => { e.preventDefault(); const f = e.target;
   act('token_create', {name: f.querySelector('[name=name]').value, role: f.querySelector('[name=role]').value, days: Number(f.querySelector('[name=days]').value),
    scope: readScope(f, 'tok'), networks: f.querySelector('[name=networks]').value.trim() || null},
    r => { shown = {title: 'Token ' + r.token.name, value: r.secret, note: 'Copy it now: it is not stored and cannot be shown again. Send it as "Authorization: Bearer <token>".'}; f.reset(); }); }},
  h('h3', {text: 'New token'}),
  h('div', {class: 'ax-grid'},
   h('label', {}, 'Name', h('input', {name: 'name', required: true, maxlength: '48', placeholder: 'Reporting', spellcheck: 'false'})),
   h('label', {}, 'Access', h('select', {name: 'role'}, h('option', {value: 'read', text: 'Read'}), h('option', {value: 'request', text: 'Read and request approval'}))),
   h('label', {}, 'Expires after (days)', h('input', {name: 'days', type: 'number', min: '1', max: '365', value: '90', required: true})),
   h('label', {}, 'Allowed from (networks, one per line)', h('textarea', {name: 'networks', rows: '2', spellcheck: 'false', placeholder: (S.default_networks || []).join('\n')}))),
  scopePicker('tok', null),
  h('p', {class: 'muted', text: 'A token can never change a setting, a user or another token. With "Read and request approval" it can ask to approve updates, install approved updates or restart a device; those requests wait here.'}),
  h('button', {type: 'submit', class: 'button', text: 'Make token'}));
 const rows = S.tokens.map(t => h('tr', {'data-state': t.state},
  h('td', {}, h('strong', {text: t.name}), h('div', {class: 'muted mono', text: t.prefix + '_…'})),
  h('td', {text: t.role === 'request' ? 'Read and request approval' : 'Read'}), h('td', {text: scopeText(t.scope)}), h('td', {class: 'mono', text: t.networks.join(' ')}),
  h('td', {text: t.state === 'active' ? 'Expires ' + when(t.expires) : t.state === 'revoked' ? 'Revoked ' + when(t.revoked) + ' by ' + t.revoked_by : 'Expired ' + when(t.expires)}),
  h('td', {text: t.last_used ? when(t.last_used) + ' from ' + t.last_client : 'Never used'}),
  h('td', {}, t.state === 'active' ? h('button', {type: 'button', class: 'button secondary', 'data-hx-change': '', text: 'Revoke',
   onclick: () => { if (confirm('Revoke ' + t.name + '? Programs using it stop working at once and its waiting requests are canceled.')) act('token_revoke', {id: t.id}); }}) : null)));
 return [h('div', {class: 'sectionhead'}, h('h2', {text: 'API tokens'}), h('span', {text: 'Base address ' + S.api_url + ' · only a hash of each token is kept'})),
  shown ? secretBox(shown.title, shown.value, shown.note) : null,
  h('div', {class: 'panel tablewrap'}, rows.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Token', 'Access', 'Devices', 'Allowed from', 'Expiry', 'Last used', ''].map(t => h('th', {text: t})))), h('tbody', {}, rows))
   : h('p', {class: 'muted', text: 'No tokens yet.'})),
  h('details', {class: 'panel ax-history'}, h('summary', {text: 'Endpoints (' + ENDPOINTS.length + ')'}),
   h('table', {}, h('tbody', {}, ENDPOINTS.map(([e, what]) => h('tr', {}, h('td', {class: 'mono', text: e}), h('td', {text: what})))))),
  h('div', {class: 'panel'}, form)];
}
function hookForm(hk) {
 const f = h('form', {class: 'ax-form', 'data-hx-change': '', onsubmit: e => { e.preventDefault();
   const body = {name: f.querySelector('[name=name]').value, url: f.querySelector('[name=url]').value.trim(), enabled: f.querySelector('[name=enabled]').checked,
    events: [...f.querySelectorAll('[data-event]:checked')].map(i => i.dataset.event), scope: readScope(f, 'hook')};
   if (hk) { body.id = hk.id; body.rotate = f.querySelector('[name=rotate]').checked; }
   act('webhook_save', body, r => { editing = null; if (r.secret) shown = {title: 'Signing secret for ' + r.hook.name, value: r.secret, note: 'Copy it to the receiving service now: it is not shown again. Check X-HyperX-Signature with it.'}; }); }},
  h('h3', {text: hk ? 'Change ' + hk.name : 'New receiver'}),
  h('div', {class: 'ax-grid'},
   h('label', {}, 'Name', h('input', {name: 'name', required: true, maxlength: '48', value: hk ? hk.name : '', spellcheck: 'false'})),
   h('label', {}, 'Address (https only)', h('input', {name: 'url', type: 'password', autocomplete: 'off', required: !hk, spellcheck: 'false',
    placeholder: hk ? 'Saved (' + hk.host + '). Leave blank to keep it.' : 'https://hooks.example.com/hyperx'}))),
  h('fieldset', {class: 'ax-events'}, h('legend', {text: 'Events'}), (S.events || []).map(ev => h('label', {class: 'ax-check'},
   h('input', {type: 'checkbox', 'data-event': ev, checked: hk ? hk.events.includes(ev) : !ev.startsWith('approval')}), ' ' + (EVENT[ev] || ev)))),
  scopePicker('hook', hk ? hk.scope : null),
  h('label', {class: 'ax-check'}, h('input', {type: 'checkbox', name: 'enabled', checked: hk ? hk.enabled : true}), ' Send events'),
  hk ? h('label', {class: 'ax-check'}, h('input', {type: 'checkbox', name: 'rotate'}), ' Make a new signing secret (the old one stops working)') : null,
  h('div', {class: 'ax-row'}, h('button', {type: 'submit', class: 'button', text: hk ? 'Save receiver' : 'Add receiver'}),
   hk ? h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: () => { editing = null; render(); }}) : null));
 return f;
}
function hooksPanel() {
 const rows = (S.hooks || []).map(x => h('tr', {},
  h('td', {}, h('strong', {text: x.name}), h('div', {class: 'muted mono', text: x.host})),
  h('td', {text: x.events.map(e => EVENT[e] || e).join(', ')}), h('td', {text: scopeText(x.scope)}),
  h('td', {text: x.enabled ? (x.waiting ? x.waiting + ' waiting' : 'On') : 'Off'}),
  h('td', {text: x.last_status ? x.last_status + ' · ' + when(x.last_at) : '—'}),
  h('td', {class: 'ax-row', 'data-hx-change': ''},
   h('button', {type: 'button', class: 'button secondary', text: 'Test', onclick: () => act('webhook_test', {id: x.id}, r => say('Test: ' + r.status, r.ok ? 'good' : 'bad'))}),
   x.failed ? h('button', {type: 'button', class: 'button secondary', text: 'Retry ' + x.failed + ' failed', onclick: () => act('webhook_retry', {hook: x.id}, r => say(r.queued + ' sent again on the next run', 'good'))}) : null,
   h('button', {type: 'button', class: 'button secondary', text: 'Change', onclick: () => { editing = x.id; render(); }}),
   h('button', {type: 'button', class: 'button secondary', text: 'Delete', onclick: () => { if (confirm('Delete the receiver ' + x.name + '? Events waiting for it are dropped.')) act('webhook_delete', {id: x.id}); }}))));
 const deliveries = (S.deliveries || []).slice(0, 20);
 return [h('div', {class: 'sectionhead'}, h('h2', {text: 'Webhooks'}), h('span', {text: 'Signed JSON to your own services: X-HyperX-Signature = sha256= HMAC-SHA256 of "timestamp.body"'})),
  h('div', {class: 'panel tablewrap'}, rows.length ? h('table', {}, h('thead', {}, h('tr', {}, ['Receiver', 'Events', 'Devices', 'State', 'Last delivery', ''].map(t => h('th', {text: t})))), h('tbody', {}, rows))
   : h('p', {class: 'muted', text: 'No receivers yet.'})),
  h('div', {class: 'panel'}, hookForm(editing ? (S.hooks || []).find(x => x.id === editing) : null)),
  deliveries.length ? h('details', {class: 'panel ax-history'}, h('summary', {text: 'Recent deliveries'}),
   h('table', {}, h('thead', {}, h('tr', {}, ['Queued', 'Event', 'Receiver', 'State', 'Attempts', 'Answer', ''].map(t => h('th', {text: t})))),
    h('tbody', {}, deliveries.map(d => h('tr', {}, h('td', {text: when(d.created)}), h('td', {text: d.event}),
     h('td', {text: ((S.hooks || []).find(x => x.id === d.hook) || {}).name || '—'}), h('td', {text: d.state}), h('td', {text: d.attempts}), h('td', {text: d.last_status || '—'}),
     h('td', {'data-hx-change': ''}, d.state === 'failed' ? h('button', {type: 'button', class: 'button secondary', text: 'Retry', onclick: () => act('webhook_retry', {delivery: d.id}, () => say('Sent again on the next run', 'good'))}) : null)))))) : null];
}
function render() {
 if (!S) return;
 root.replaceChildren(...requestsPanel(), ...tokensPanel(), ...hooksPanel());
 if (ro()) for (const e of root.querySelectorAll('[data-hx-change]')) e.hidden = true;
}
function onRoute() { if (location.hash === '#api') load(); }
window.addEventListener('hashchange', onRoute);
setInterval(() => { if (location.hash === '#api' && !document.hidden && !shown && !editing && !root.contains(document.activeElement)) load(); }, 20000);
onRoute();
})();
