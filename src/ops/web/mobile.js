/* HX PORTAL 1.0: HyperX RMM Mobile (/m/), the technicians' phone app. An installable page over the same servers as the
 * dashboard: the same sign-in cookie, the same role checks (every change is decided by the server, never here) and the
 * same audit log. Views: Home, Devices (with quick actions), Alerts (acknowledge), Approvals (fresh two-factor code),
 * Help requests (reply) and Tickets.
 *   devices   GET /api/agent-fleet          actions   POST /updates/command/api/run
 *   alerts    GET/POST /api/incidents       approvals /updates/command/approvals/api/ + POST /auth/api/stepup
 *   help      GET/POST /api/help            tickets   GET /api/psa           push   /updates/api/push + /sw.js */
(() => {
'use strict';
const $ = id => document.getElementById(id);
const main = $('m-main');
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
async function call(method, url, headers, body) {
 const r = await fetch(url, {method, cache: 'no-store', credentials: 'same-origin', headers: body ? {...headers, 'Content-Type': 'application/json'} : (headers || {}),
  body: body ? JSON.stringify(body) : undefined});
 if (r.status === 401) { location.replace('/auth/?next=m'); throw Error('Sign in again'); }
 const t = await r.text(); let d = {};
 try { d = JSON.parse(t); } catch (e) { d = {error: t.trim().slice(0, 200)}; }
 if (!r.ok) { const e = Error(d.error || d.message || 'The server refused the request (HTTP ' + r.status + ')'); e.status = r.status; e.data = d; throw e; }
 return d;
}
const get = (url, headers) => call('GET', url, headers);
const H = {inc: {'X-HX-Incidents': '1'}, ap: {'X-HX-Approval': '1'}, cmd: {'X-HX-Command': '1'}, help: {'X-HX-Help': '1'}, up: {'X-HX-Update': '1'}};
const ago = t => {
 if (!t) return 'never';
 const s = Math.max(0, Date.now() / 1000 - t);
 return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 129600 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' d ago';
};
const when = t => t ? new Date(t * 1000).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'}) : 'never';
function badge(id, n) { const b = $(id); if (b) { b.textContent = n > 99 ? '99+' : String(n); b.hidden = !n; } }
function msgLine() { return h('p', {class: 'm-msg', role: 'status'}); }
function say(p, text, bad) { p.textContent = text || ''; p.dataset.state = bad ? 'bad' : (text ? 'good' : ''); }
function card(...kids) { return h('section', {class: 'm-card'}, ...kids); }
function errorCard(e) {
 return card(h('p', {class: 'm-bad', text: e.status === 403 ? 'Your role cannot open this here. ' + (e.message || '') : e.message}));
}
const pending = {};   // last loaded data, for the badges and the home screen
let me = null;

// ------------------------------------------------------------------------------------------- data
async function fleet() { const d = await get('/api/agent-fleet'); pending.fleet = d; return d; }
async function incidents() { const d = await get('/api/incidents'); pending.incidents = d; badge('m-badge-alerts', d.groups.reduce((n, g) => n + g.incidents.filter(i => !i.ack).length, 0)); return d; }
async function approvals() { const d = await get('/updates/command/approvals/api/pending', H.ap); pending.approvals = d; badge('m-badge-approvals', d.items.length); return d; }
async function helpRequests() { const d = await get('/api/help'); pending.help = d; badge('m-badge-more', d.requests.filter(r => r.state === 'new').length); return d; }
async function refreshBadges() { await Promise.allSettled([incidents(), approvals(), helpRequests()]); }

// ------------------------------------------------------------------------------------------- views
async function home() {
 const [f, inc, ap, hp] = await Promise.allSettled([fleet(), incidents(), approvals(), helpRequests()]);
 const tiles = [];
 const tile = (n, label, href, tone) => h('a', {class: 'm-tile', href, 'data-tone': tone || ''}, h('b', {text: String(n)}), h('span', {text: label}));
 if (f.status === 'fulfilled') {
  const a = f.value.agents || [];
  const off = a.filter(x => x.enrolled && !x.online).length;
  tiles.push(tile(a.filter(x => x.online).length, 'online', '#devices'), tile(off, 'offline', '#devices/offline', off ? 'warn' : ''));
 }
 if (inc.status === 'fulfilled') { const n = inc.value.groups.reduce((s, g) => s + g.incidents.filter(i => !i.ack).length, 0); tiles.push(tile(n, 'open alerts', '#alerts', n ? 'bad' : '')); }
 if (ap.status === 'fulfilled') tiles.push(tile(ap.value.items.length, 'approvals waiting', '#approvals', ap.value.items.length ? 'warn' : ''));
 if (hp.status === 'fulfilled') { const n = hp.value.requests.filter(r => r.state !== 'resolved').length; tiles.push(tile(n, 'open help requests', '#help', n ? 'warn' : '')); }
 const kids = [h('h1', {text: 'Good ' + (new Date().getHours() < 12 ? 'morning' : new Date().getHours() < 18 ? 'afternoon' : 'evening') + (me ? ', ' + me.user : '')}),
  h('div', {class: 'm-tiles'}, ...tiles)];
 if (inc.status === 'fulfilled' && inc.value.groups.length) {
  kids.push(card(h('h2', {text: 'Worst right now'}), h('ul', {class: 'm-list'}, ...inc.value.groups.slice(0, 5).map(g =>
   h('li', {}, h('a', {href: g.device ? '#device/' + encodeURIComponent(g.device) : '#alerts', class: 'm-row'},
    h('span', {class: 'm-dot', 'data-level': g.worst}), h('div', {}, h('b', {text: g.group}), h('p', {class: 'm-muted', text: g.incidents[0].subject + (g.count > 1 ? ' and ' + (g.count - 1) + ' more' : '')}))))))));
  if (inc.value.stale) kids.push(h('p', {class: 'm-muted', text: 'Sentinel has not checked for more than 10 minutes.'}));
 }
 kids.push(pushCard());
 return kids;
}
function deviceRow(a) {
 return h('li', {}, h('a', {href: '#device/' + encodeURIComponent(a.name), class: 'm-row'},
  h('span', {class: 'm-dot', 'data-level': a.online ? 'ok' : a.enrolled ? 'warning' : 'none'}),
  h('div', {}, h('b', {text: a.name}), h('p', {class: 'm-muted', text: [a.os || a.kind, a.online ? 'online' : 'last seen ' + ago(a.last_seen)].filter(Boolean).join(' · ')}))));
}
async function devices(filter) {
 const d = await fleet();
 const rows = (d.agents || []).slice().sort((a, b) => (a.online - b.online) || a.name.localeCompare(b.name));
 const q = h('input', {type: 'search', placeholder: 'Search devices', 'aria-label': 'Search devices', autocomplete: 'off'});
 const only = h('select', {'aria-label': 'Show'}, h('option', {value: '', text: 'All'}), h('option', {value: 'offline', text: 'Offline'}), h('option', {value: 'online', text: 'Online'}));
 only.value = filter === 'offline' ? 'offline' : '';
 const list = h('ul', {class: 'm-list'});
 const draw = () => {
  const s = q.value.trim().toLowerCase();
  const shown = rows.filter(a => (!s || (a.name + ' ' + (a.os || '')).toLowerCase().includes(s)) && (!only.value || (only.value === 'online') === !!a.online));
  list.replaceChildren(...(shown.length ? shown.slice(0, 300).map(deviceRow) : [h('li', {class: 'm-muted', text: 'No device matches.'})]));
 };
 q.addEventListener('input', draw); only.addEventListener('change', draw); draw();
 return [h('h1', {text: 'Devices'}), h('div', {class: 'm-filter'}, q, only), card(list)];
}
const ACTIONS = [['heartbeat_now', 'Fresh heartbeat', 'Ask the agent to report now.'], ['patch_scan', 'Patch scan', 'Look for updates now.'],
 ['diagnostics', 'Diagnostics', 'Collect system diagnostics.'], ['agent_status', 'Agent status', 'Check the agent and its updater.']];
async function device(name) {
 const [d, inc, hp] = await Promise.allSettled([fleet(), incidents(), helpRequests()]);
 const a = d.status === 'fulfilled' ? (d.value.agents || []).find(x => x.name === name) : null;
 if (!a) return [h('a', {href: '#devices', class: 'm-back', text: '← Devices'}), card(h('p', {text: 'No device called ' + name + ' that you can see.'}))];
 const kids = [h('a', {href: '#devices', class: 'm-back', text: '← Devices'}), h('h1', {text: a.name}),
  card(h('dl', {class: 'm-dl'}, h('dt', {text: 'State'}), h('dd', {text: a.online ? 'Online' : a.enrolled ? 'Offline' : 'Not enrolled'}),
   h('dt', {text: 'Last seen'}), h('dd', {text: when(a.last_seen)}), h('dt', {text: 'System'}), h('dd', {text: a.os_detail || a.os || a.kind || '—'}),
   h('dt', {text: 'Agent'}), h('dd', {text: (a.reported_label || a.reported_version || '—') + (a.status && a.status !== 'current' ? ' (' + a.status.replace(/_/g, ' ') + ')' : '')}),
   h('dt', {text: 'Patch scan'}), h('dd', {text: (a.patch_status || 'unknown').replace(/_/g, ' ') + (a.patch_received ? ' · ' + ago(a.patch_received) : '')})))];
 const g = inc.status === 'fulfilled' ? inc.value.groups.find(x => x.device === name) : null;
 if (g) kids.push(card(h('h2', {text: 'Open alerts'}), h('ul', {class: 'm-list'}, ...g.incidents.map(alertItem))));
 const reqs = hp.status === 'fulfilled' ? hp.value.requests.filter(r => r.host === name && r.state !== 'resolved') : [];
 if (reqs.length) kids.push(card(h('h2', {text: 'Help requests'}), h('ul', {class: 'm-list'}, ...reqs.map(helpRow))));
 const m = msgLine();
 kids.push(card(h('h2', {text: 'Quick actions'}), h('div', {class: 'm-actions'}, ...ACTIONS.map(([act, label, what]) =>
  h('button', {type: 'button', class: 'm-button secondary', text: label, title: what, disabled: !a.online, onclick: async e => {
   if (!confirm(label + ' on ' + name + '?')) return;
   e.target.disabled = true; say(m, 'Sending…');
   try { const r = await call('POST', '/updates/command/api/run', H.cmd, {host: name, action: act, confirm: true}); say(m, label + ' queued. Results appear on the device page in the dashboard.' + (r.id ? '' : '')); }
   catch (x) { say(m, x.message, true); } finally { e.target.disabled = false; }
  }}))), a.online ? null : h('p', {class: 'm-muted', text: 'The device is offline: actions wait until it is back.'}), m));
 kids.push(h('a', {class: 'm-button', href: '/#device/' + encodeURIComponent(name) + '/agents', text: 'Open in the full dashboard'}));
 return kids;
}
function alertItem(i) {
 const m = msgLine();
 return h('li', {class: 'm-alert'}, h('div', {class: 'm-row'}, h('span', {class: 'm-dot', 'data-level': i.level}),
  h('div', {}, h('b', {text: i.subject}), h('p', {class: 'm-muted', text: i.message || ''}),
   h('p', {class: 'm-muted', text: 'Since ' + ago(i.first) + (i.ack ? ' · acknowledged by ' + i.ack.by.split(' @ ')[0] + (i.ack.note ? ': ' + i.ack.note : '') : '')}))),
  h('div', {class: 'm-actions'}, h('button', {type: 'button', class: 'm-button secondary', text: i.ack ? 'Remove acknowledgement' : 'Acknowledge', onclick: async e => {
   const note = i.ack ? '' : (prompt('Note for the team (optional)', '') ?? null);
   if (note === null) return;
   e.target.disabled = true;
   try { await call('POST', '/api/incidents', H.inc, i.ack ? {action: 'unack', key: i.key} : {action: 'ack', key: i.key, note}); render(); }
   catch (x) { say(m, x.message, true); e.target.disabled = false; }
  }})), m);
}
async function alerts() {
 const d = await incidents();
 const kids = [h('h1', {text: 'Alerts'})];
 if (d.stale) kids.push(h('p', {class: 'm-warn', text: 'Sentinel has not checked for more than 10 minutes; this list may be old.'}));
 if (!d.groups.length) kids.push(card(h('p', {text: 'Nothing is wrong right now.'})));
 for (const g of d.groups) kids.push(card(h('h2', {}, g.device ? h('a', {href: '#device/' + encodeURIComponent(g.device), text: g.group}) : g.group),
  h('ul', {class: 'm-list'}, ...g.incidents.map(alertItem))));
 return kids;
}
let stepupUntil = 0;
async function approvalsView() {
 const d = await approvals();
 stepupUntil = Math.max(stepupUntil, (d.stepup_until || 0) * 1000);
 const kids = [h('h1', {text: 'Approvals'}), ...d.problems.map(p => h('p', {class: 'm-warn', text: p}))];
 if (!d.items.length) kids.push(card(h('p', {text: 'Nothing waits for your approval.'})));
 for (const it of d.items) {
  const m = msgLine(), codeBox = h('div', {hidden: true});
  const apply = async decision => {
   say(m, decision === 'approve' ? 'Approving…' : 'Declining…');
   try { const r = await call('POST', '/updates/command/approvals/api/decide', H.ap, {source: it.source, id: it.id, decision}); say(m, r.result || 'Done.'); setTimeout(render, 1200); }
   catch (x) { if (x.data && x.data.need === 'stepup') { stepupUntil = 0; ask(decision); say(m, ''); } else say(m, x.message, true); }
  };
  const ask = decision => {
   const code = h('input', {type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 7, placeholder: '123456', 'aria-label': 'Authenticator code'});
   const form = h('form', {class: 'm-code'}, code, h('button', {type: 'submit', class: 'm-button', text: 'Confirm'}));
   form.addEventListener('submit', async e => { e.preventDefault();
    try { const r = await call('POST', '/auth/api/stepup', {}, {code: code.value.trim()}); stepupUntil = (r.until || 0) * 1000; codeBox.hidden = true; await apply(decision); }
    catch (x) { if (x.data && x.data.need === 'signin') location.replace('/auth/?next=m'); else { say(m, x.message, true); code.select(); } } });
   codeBox.replaceChildren(h('p', {class: 'm-muted', text: 'Enter the newest code from your authenticator app. It confirms it is you for 5 minutes.'}), form);
   codeBox.hidden = false; code.focus();
  };
  const tap = decision => () => Date.now() < stepupUntil - 5000 ? apply(decision) : ask(decision);
  kids.push(card(h('p', {class: 'm-muted', text: it.source_label + ' · ' + ago(it.at)}), h('h2', {text: it.title}), it.detail ? h('p', {text: it.detail}) : null,
   it.requested_by ? h('p', {class: 'm-muted', text: 'Requested by ' + it.requested_by}) : null,
   d.can_decide ? h('div', {class: 'm-actions'}, h('button', {type: 'button', class: 'm-button', text: 'Approve', onclick: tap('approve')}),
    h('button', {type: 'button', class: 'm-button secondary', text: 'Decline', onclick: tap('decline')})) : h('p', {class: 'm-muted', text: 'Only administrators approve requests.'}),
   codeBox, m));
 }
 return kids;
}
function helpRow(r) {
 return h('li', {}, h('a', {href: '#help/' + encodeURIComponent(r.id), class: 'm-row'}, h('span', {class: 'm-dot', 'data-level': r.urgency === 'high' ? 'critical' : r.state === 'new' ? 'warning' : 'ok'}),
  h('div', {}, h('b', {text: r.subject}), h('p', {class: 'm-muted', text: r.host + ' · ' + (r.user || '') + ' · ' + r.state.replace(/_/g, ' ') + ' · ' + ago(r.updated || r.created)}))));
}
async function help(id) {
 const d = await helpRequests();
 if (!id) {
  const open = d.requests.filter(r => r.state !== 'resolved');
  return [h('a', {href: '#more', class: 'm-back', text: '← More'}), h('h1', {text: 'Help requests'}), card(open.length ? h('ul', {class: 'm-list'}, ...open.map(helpRow)) : h('p', {text: 'No open help requests.'}))];
 }
 const r = d.requests.find(x => x.id === id);
 if (!r) return [h('a', {href: '#help', class: 'm-back', text: '← Help requests'}), card(h('p', {text: 'This request is gone.'}))];
 const kids = [h('a', {href: '#help', class: 'm-back', text: '← Help requests'}), h('h1', {text: r.subject}),
  h('p', {class: 'm-muted'}, h('a', {href: '#device/' + encodeURIComponent(r.host), text: r.host}), ' · ' + (r.user || '') + ' · ' + when(r.created) + ' · urgency ' + r.urgency),
  card(h('p', {class: 'm-pre', text: r.message || ''}), r.contact && (r.contact.phone || r.contact.email) ? h('p', {class: 'm-muted'}, 'Contact: ',
   r.contact.phone ? h('a', {href: 'tel:' + String(r.contact.phone).replace(/[^0-9+]/g, ''), text: r.contact.phone}) : null, r.contact.phone && r.contact.email ? ' · ' : null,
   r.contact.email ? h('a', {href: 'mailto:' + r.contact.email, text: r.contact.email}) : null) : null)];
 const conv = r.messages.filter(x => x.kind !== 'event');
 if (conv.length) kids.push(card(h('ol', {class: 'm-conv'}, ...conv.map(x => h('li', {'data-kind': x.kind}, h('p', {class: 'm-muted', text: (x.kind === 'note' ? 'Internal note · ' : '') + (x.by || '').split(' @ ')[0] + ' · ' + ago(x.at)}), h('p', {class: 'm-pre', text: x.text}))))));
 if (!d.read_only && r.state !== 'resolved') {
  const text = h('textarea', {rows: 4, maxlength: 4000, required: true, placeholder: 'Your answer appears in the HyperX Help app on ' + r.host});
  const m = msgLine();
  const form = h('form', {class: 'm-form'}, text, h('div', {class: 'm-actions'}, h('button', {type: 'submit', class: 'm-button', text: 'Send reply'}),
   h('button', {type: 'button', class: 'm-button secondary', text: 'Mark resolved', onclick: async () => {
    try { await call('POST', '/api/help', H.help, {action: 'state', id: r.id, state: 'resolved'}); render(); } catch (x) { say(m, x.message, true); } }})), m);
  form.addEventListener('submit', async e => { e.preventDefault();
   try { await call('POST', '/api/help', H.help, {action: 'reply', id: r.id, text: text.value}); render(); } catch (x) { say(m, x.message, true); } });
  kids.push(card(form));
 }
 return kids;
}
async function tickets() {
 const d = await get('/api/psa');
 const open = d.tickets.filter(t => !['resolved', 'closed'].includes(t.status));
 const late = t => ['breached', 'at_risk'].find(s => [t.sla.response.state, t.sla.resolve.state].includes(s));
 open.sort((a, b) => (late(b) === 'breached') - (late(a) === 'breached') || (late(b) ? 1 : 0) - (late(a) ? 1 : 0) || b.updated - a.updated);
 return [h('a', {href: '#more', class: 'm-back', text: '← More'}), h('h1', {text: 'Tickets'}),
  h('p', {class: 'm-muted', text: open.length + ' open · ' + d.counts.breached + ' past their SLA · ' + d.counts.at_risk + ' at risk'}),
  card(open.length ? h('ul', {class: 'm-list'}, ...open.slice(0, 200).map(t => h('li', {}, h('a', {class: 'm-row', href: '/#tickets'},
   h('span', {class: 'm-dot', 'data-level': late(t) === 'breached' ? 'critical' : late(t) ? 'warning' : 'ok'}),
   h('div', {}, h('b', {text: '#' + t.id + ' ' + t.subject}), h('p', {class: 'm-muted', text: t.client_name + (t.device ? ' · ' + t.device : '') + ' · ' + t.status + ' · ' + t.priority + (t.assignee ? ' · ' + t.assignee : '')})))))) : h('p', {text: 'No open tickets.'})),
  h('p', {class: 'm-muted', text: 'Tap a ticket to work it in the full dashboard.'})];
}
async function more() {
 const hp = pending.help;
 const link = (href, label, sub) => h('li', {}, h('a', {class: 'm-row', href}, h('div', {}, h('b', {text: label}), sub ? h('p', {class: 'm-muted', text: sub}) : null)));
 return [h('h1', {text: 'More'}), card(h('ul', {class: 'm-list'},
  link('#help', 'Help requests', hp ? hp.requests.filter(r => r.state !== 'resolved').length + ' open' : null),
  link('#tickets', 'Tickets'), link('/', 'Full dashboard', 'Everything else, best on a larger screen'),
  link('#signout', 'Sign out', me ? 'Signed in as ' + me.user : null))), pushCard()];
}

// ------------------------------------------------------------------------------------------- push on this phone
function pushCard() {
 const box = card(h('h2', {text: 'Push on this phone'}), h('p', {class: 'm-muted', text: 'Checking…'}));
 (async () => {
  const supported = window.isSecureContext && 'serviceWorker' in navigator && 'PushManager' in window && 'Notification' in window;
  const standalone = matchMedia('(display-mode: standalone)').matches || navigator.standalone === true;
  const ios = /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === 'MacIntel' && navigator.maxTouchPoints > 1);
  const m = msgLine();
  if (!supported) { box.replaceChildren(h('h2', {text: 'Push on this phone'}), h('p', {class: 'm-muted', text: ios && !standalone ? 'On iPhone and iPad, add HyperX RMM to the Home Screen first (Share › Add to Home Screen), open it from there and turn push on here (iOS 16.4 or later).' : 'This browser cannot receive push notifications.'})); return; }
  let info;
  try { info = await get('/updates/api/push', H.up); } catch (x) { box.replaceChildren(h('h2', {text: 'Push on this phone'}), h('p', {class: 'm-muted', text: x.message})); return; }
  const reg = (await navigator.serviceWorker.getRegistration('/')) || await navigator.serviceWorker.register('/sw.js', {scope: '/'});
  const sub = await reg.pushManager.getSubscription();
  const key = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - s.length % 4) % 4)), c => c.charCodeAt(0));
  const on = h('button', {type: 'button', class: 'm-button', text: sub ? 'Push is on · send a test' : 'Turn on push', disabled: !info.available, onclick: async e => {
   e.target.disabled = true;
   try {
    if (!sub) {
     if (await Notification.requestPermission() !== 'granted') throw Error('Notifications were not allowed. Allow them in the phone settings.');
     await navigator.serviceWorker.ready;
     const s = await reg.pushManager.subscribe({userVisibleOnly: true, applicationServerKey: key(info.public_key)});
     await call('POST', '/updates/api/push/subscribe', H.up, {subscription: s.toJSON()});
     say(m, 'Push is on for this phone.'); box.replaceWith(pushCard());
    } else { const r = await call('POST', '/updates/api/push/test', H.up, {}); say(m, r.ok ? 'Test sent. It should arrive in a few seconds.' : r.error, !r.ok); }
   } catch (x) { say(m, x.message, true); } finally { e.target.disabled = false; }
  }});
  box.replaceChildren(h('h2', {text: 'Push on this phone'}), h('p', {class: 'm-muted', text: info.available ? 'Alerts and approval requests arrive here even when the app is closed.' : (info.problem || 'Push is not available on this server.')}), on, m);
 })().catch(() => box.replaceChildren(h('h2', {text: 'Push on this phone'}), h('p', {class: 'm-muted', text: 'Push could not be checked here.'})));
 return box;
}

// ------------------------------------------------------------------------------------------- routing
let rendering = 0;
async function render() {
 const hash = decodeURIComponent(location.hash.slice(1)) || 'home';
 if (hash === 'signout') {
  try { await call('POST', '/auth/api/logout', {}, {}); } catch (e) { /* signed out anyway */ }
  location.replace('/auth/?next=m'); return;
 }
 const [view, arg] = hash.split('/');
 const tab = {device: 'devices', help: 'more', tickets: 'more'}[view] || view;
 for (const a of document.querySelectorAll('.m-nav a')) if (a.dataset.view === tab) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
 const views = {home, devices: () => devices(arg), device: () => device(arg), alerts, approvals: approvalsView, help: () => help(arg), tickets, more};
 const fn = views[view] || home;
 const n = ++rendering;
 try { const kids = await fn(); if (n === rendering) { main.replaceChildren(...kids); } }
 catch (x) { if (n === rendering) main.replaceChildren(errorCard(x), h('button', {type: 'button', class: 'm-button secondary', text: 'Try again', onclick: render})); }
}
window.addEventListener('hashchange', () => { render(); window.scrollTo(0, 0); });
document.addEventListener('visibilitychange', () => { if (!document.hidden && !main.querySelector('form:focus-within, .m-code')) { refreshBadges(); if (['', '#home', '#alerts', '#approvals'].includes(location.hash)) render(); } });
setInterval(() => { if (!document.hidden) refreshBadges(); }, 60000);
(async () => {
 try { me = await get('/auth/api/me'); $('m-user').textContent = me.user + (me.read_only ? ' · read-only' : ''); } catch (e) { /* the views say what is wrong */ }
 render();
})();
})();
