/* HX PORTAL 1.0: the client portal (/portal/). People at a client sign in with their portal account (password and an
 * authenticator code), and see their own devices and tickets. Every answer comes from /portal/api/ (hxportal_server.py),
 * which decides what this account may see; this page only draws it. */
(() => {
'use strict';
const API = '/portal/api/';
const $ = id => document.getElementById(id);
const main = $('pt-main');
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
async function call(op, body) {
 const r = await fetch(API + op, {method: body ? 'POST' : 'GET', cache: 'no-store', credentials: 'same-origin',
  headers: body ? {'Content-Type': 'application/json', 'X-HX-Portal': '1'} : {}, body: body ? JSON.stringify(body) : undefined});
 let d = {};
 try { d = await r.json(); } catch (e) { d = {error: 'The portal did not answer (HTTP ' + r.status + ')'}; }
 if (!r.ok) { const e = Error(d.error || 'The request was refused (HTTP ' + r.status + ')'); e.status = r.status; throw e; }
 return d;
}
const when = t => t ? new Date(t * 1000).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'}) : 'never';
const ago = t => {
 if (!t) return 'never';
 const s = Math.max(0, Date.now() / 1000 - t);
 return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' minutes ago' : s < 129600 ? Math.round(s / 3600) + ' hours ago' : Math.round(s / 86400) + ' days ago';
};
const STATUS = {new: 'New', open: 'In progress', waiting: 'Waiting for you', resolved: 'Resolved', closed: 'Closed'};
const PRIO = {urgent: 'Urgent: we cannot work', high: 'High', normal: 'Normal', low: 'Low'};
const CHECK = {successful: 'Checked', failed: 'Check failed', stale: 'Not checked recently', not_reported: 'Not reported yet'};
let me = null, view = 'overview';
function msgLine() { return h('p', {class: 'pt-msg', role: 'status'}); }
function say(p, text, bad) { p.textContent = text || ''; p.dataset.state = bad ? 'bad' : (text ? 'good' : ''); }
async function busy(form, fn) { const b = form.querySelector('button[type=submit]'); if (b) b.disabled = true; try { await fn(); } finally { if (b) b.disabled = false; } }
function drawQR(canvas, text) {
 if (typeof qrcode !== 'function') { canvas.hidden = true; return; }
 const q = qrcode(0, 'M'); q.addData(text); q.make();
 const n = q.getModuleCount(), size = canvas.width, s = Math.floor(size / (n + 8)), off = Math.floor((size - s * n) / 2), x = canvas.getContext('2d');
 x.fillStyle = '#fff'; x.fillRect(0, 0, size, size); x.fillStyle = '#000';
 for (let r = 0; r < n; r++) for (let k = 0; k < n; k++) if (q.isDark(r, k)) x.fillRect(off + k * s, off + r * s, s, s);
}
function recoveryCard(codes, next) {
 const list = h('ol', {class: 'pt-codes'}, ...codes.map(c => h('li', {text: c})));
 const m = msgLine();
 return h('section', {class: 'pt-card pt-narrow'}, h('h1', {text: 'Save your recovery codes'}),
  h('p', {text: 'If you lose your phone, each of these codes lets you sign in once instead of a code from the app. Keep them in a password manager or on paper. They are not shown again.'}),
  list, h('div', {class: 'pt-actions'},
   h('button', {type: 'button', class: 'pt-button secondary', text: 'Copy', onclick: async () => { try { await navigator.clipboard.writeText(codes.join('\n')); say(m, 'Copied.'); } catch (e) { say(m, 'Copying is blocked here; write the codes down instead.', true); } }}),
   h('button', {type: 'button', class: 'pt-button', text: 'I saved them, continue', onclick: next})), m);
}

// ------------------------------------------------------------------------------------------- sign-in
function signIn(note) {
 shell(false);
 const email = h('input', {type: 'email', autocomplete: 'username', required: true, maxlength: 254, id: 'pt-email'});
 const pw = h('input', {type: 'password', autocomplete: 'current-password', required: true, maxlength: 256, id: 'pt-pw'});
 const code = h('input', {type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 14, id: 'pt-code', placeholder: '123456'});
 const m = msgLine(); if (note) say(m, note);
 const codeRow = h('label', {hidden: true}, 'Code from your authenticator app (or a recovery code)', code);
 const form = h('form', {class: 'pt-form'}, h('label', {}, 'E-mail address', email), h('label', {}, 'Password', pw), codeRow,
  h('button', {type: 'submit', class: 'pt-button', text: 'Sign in'}), m);
 form.addEventListener('submit', e => { e.preventDefault(); busy(form, async () => {
  say(m, '');
  try {
   const d = await call('login', {email: email.value.trim(), password: pw.value, code: codeRow.hidden ? '' : code.value.trim()});
   if (d.need === 'code') { codeRow.hidden = false; code.value = ''; code.focus(); say(m, 'Enter the 6-digit code from your authenticator app.'); return; }
   pw.value = ''; code.value = '';
   if (d.recovery_left !== null && d.recovery_left !== undefined) alert('You signed in with a recovery code. ' + d.recovery_left + ' recovery codes are left. Ask your IT team for a new invitation if you lost your phone.');
   start();
  } catch (x) { say(m, x.message, true); if (!codeRow.hidden) { code.value = ''; code.focus(); } }
 }); });
 main.replaceChildren(h('section', {class: 'pt-card pt-narrow'}, h('h1', {text: 'Sign in'}),
  h('p', {class: 'pt-muted', text: 'Use the e-mail address and password of your portal account. New here? Open the invitation link your IT team sent you.'}), form));
 email.focus();
}
function invite(token) {
 shell(false);
 main.replaceChildren(h('p', {class: 'pt-muted', text: 'Opening your invitation…'}));
 call('invite', {token}).then(d => {
  const qr = h('canvas', {width: 220, height: 220, class: 'pt-qr', 'aria-label': 'QR code for your authenticator app'});
  const pw = h('input', {type: 'password', autocomplete: 'new-password', minlength: 12, maxlength: 256, required: true});
  const pw2 = h('input', {type: 'password', autocomplete: 'new-password', minlength: 12, maxlength: 256, required: true});
  const code = h('input', {type: 'text', inputmode: 'numeric', autocomplete: 'one-time-code', maxlength: 7, required: true, placeholder: '123456'});
  const m = msgLine();
  const form = h('form', {class: 'pt-form'},
   h('h2', {text: '1. Choose a password'}), h('p', {class: 'pt-muted', text: 'At least 12 characters. A short sentence is easy to remember and hard to guess.'}),
   h('label', {}, 'Password', pw), h('label', {}, 'Password again', pw2),
   h('h2', {text: '2. Set up your authenticator app'}),
   h('p', {class: 'pt-muted', text: 'Scan the code with Microsoft Authenticator, Google Authenticator, 1Password, Bitwarden or a similar app. You enter a code from it every time you sign in.'}),
   qr, h('p', {class: 'pt-secret'}, 'Or type this key: ', h('code', {text: d.secret.replace(/(.{4})/g, '$1 ').trim()})),
   h('label', {}, 'The 6-digit code the app shows now', code),
   h('button', {type: 'submit', class: 'pt-button', text: 'Finish and sign in'}), m);
  form.addEventListener('submit', e => { e.preventDefault(); busy(form, async () => {
   if (pw.value !== pw2.value) { say(m, 'The two passwords are not the same.', true); return; }
   try {
    const r = await call('activate', {token, password: pw.value, code: code.value.trim()});
    pw.value = pw2.value = ''; history.replaceState(null, '', '/portal/');
    main.replaceChildren(recoveryCard(r.recovery, () => start()));
   } catch (x) { say(m, x.message, true); code.value = ''; code.focus(); }
  }); });
  main.replaceChildren(h('section', {class: 'pt-card pt-narrow'}, h('h1', {text: 'Welcome, ' + d.name}),
   h('p', {}, 'Your portal account for ', h('b', {text: d.client}), ' is ', h('b', {text: d.email}), '. Two short steps and you are in.'), form));
  drawQR(qr, d.uri); pw.focus();
 }).catch(x => {
  main.replaceChildren(h('section', {class: 'pt-card pt-narrow'}, h('h1', {text: 'This invitation cannot be used'}), h('p', {text: x.message}),
   h('a', {class: 'pt-button', href: '/portal/', text: 'Go to sign-in'})));
  history.replaceState(null, '', '/portal/');
 });
}

// ------------------------------------------------------------------------------------------- signed in
function shell(on) {
 $('pt-tabs').hidden = !on; $('pt-signout').hidden = !on;
 if (!on) { $('pt-client').textContent = ''; return; }
 $('pt-title').textContent = me.portal.title || 'Client portal'; document.title = me.portal.title || 'Client portal';
 $('pt-client').textContent = me.client + ' · ' + me.name;
 for (const a of $('pt-tabs').querySelectorAll('a')) if (a.dataset.view === view) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
 const p = me.portal, bits = [];
 if (p.phone) bits.push(h('span', {}, 'Phone ', h('a', {href: 'tel:' + p.phone.replace(/[^0-9+]/g, ''), text: p.phone})));
 if (p.email) bits.push(h('span', {}, 'E-mail ', h('a', {href: 'mailto:' + p.email, text: p.email})));
 if (p.hours) bits.push(h('span', {text: p.hours}));
 $('pt-foot').replaceChildren(...(bits.length ? [h('b', {text: 'Need help? '}), ...bits] : []));
}
function tile(n, label, tone, href) {
 return h(href ? 'a' : 'div', {class: 'pt-tile', 'data-tone': tone || '', href}, h('b', {text: String(n)}), h('span', {text: label}));
}
function statusChip(st) { return h('span', {class: 'pt-chip', 'data-status': st, text: STATUS[st] || st}); }
function deviceRow(d) {
 return h('li', {class: 'pt-dev', 'data-online': d.online ? '1' : '0'},
  h('div', {class: 'pt-dev-head'}, h('span', {class: 'pt-dot', 'aria-hidden': 'true'}), h('b', {text: d.name}),
   h('span', {class: 'pt-muted', text: [d.site, d.os].filter(Boolean).join(' · ')})),
  h('p', {class: 'pt-muted'}, (d.online ? 'Online' : 'Offline') + ' · last seen ' + ago(d.last_seen) + ' · updates: ' + (CHECK[d.patch_status] || d.patch_status || 'unknown')),
  d.alerts.length ? h('ul', {class: 'pt-alerts'}, ...d.alerts.map(a => h('li', {'data-level': a.level || '', text: a.subject}))) : null);
}
async function overview() {
 const d = await call('overview');
 const kids = [h('h1', {text: 'Overview'})];
 if (me.portal.welcome) kids.push(h('p', {class: 'pt-welcome', text: me.portal.welcome}));
 kids.push(h('div', {class: 'pt-tiles'}, tile(d.devices, 'devices', '', '#devices'), tile(d.online, 'online', 'good', '#devices'),
  tile(d.offline, 'offline', d.offline ? 'warn' : '', '#devices'), tile(d.attention, 'need attention', d.attention ? 'bad' : '', '#devices'),
  tile(d.tickets_open, 'open tickets', '', '#tickets'), tile(d.tickets_waiting, 'waiting for you', d.tickets_waiting ? 'warn' : '', '#tickets')));
 if (d.attention_devices.length) kids.push(h('section', {class: 'pt-card'}, h('h2', {text: 'Devices that need attention'}), h('ul', {class: 'pt-list'}, ...d.attention_devices.map(deviceRow))));
 kids.push(h('section', {class: 'pt-card'}, h('h2', {text: 'Recent tickets'}),
  d.recent_tickets.length ? h('ul', {class: 'pt-list'}, ...d.recent_tickets.map(ticketRow)) : h('p', {class: 'pt-muted', text: 'No tickets yet.'})));
 if (d.sampled) kids.push(h('p', {class: 'pt-muted pt-small', text: 'Device status from ' + when(d.sampled) + '.'}));
 return kids;
}
async function devices() {
 const d = await call('devices');
 const filter = h('input', {type: 'search', placeholder: 'Find a device', 'aria-label': 'Find a device'});
 const list = h('ul', {class: 'pt-list'});
 const draw = () => { const q = filter.value.trim().toLowerCase(); const rows = d.devices.filter(x => !q || (x.name + ' ' + x.site + ' ' + x.os).toLowerCase().includes(q));
  list.replaceChildren(...(rows.length ? rows.map(deviceRow) : [h('li', {class: 'pt-muted', text: d.devices.length ? 'No device matches.' : 'No devices yet.'})])); };
 filter.addEventListener('input', draw); draw();
 return [h('h1', {text: 'Devices'}), h('p', {class: 'pt-muted', text: d.devices.length + ' devices that your IT team looks after.'}), filter, list];
}
// HX SESSION RECORDINGS 1.0: remote sessions on this client's devices that the IT team shared, played in player.html
const KIND = {desktop: 'Remote desktop', terminal: 'Terminal'};
const length = s => { if (s === null || s === undefined) return '—'; s = Math.max(0, Math.round(s)); const m = Math.floor(s / 60); return m >= 60 ? Math.floor(m / 60) + ' h ' + (m % 60) + ' min' : m ? m + ' min ' + (s % 60) + ' s' : s + ' s'; };
async function recordings() {
 const d = await call('recordings');
 const filter = h('input', {type: 'search', placeholder: 'Find a device or technician', 'aria-label': 'Find a recording'});
 const list = h('ul', {class: 'pt-list'});
 const row = r => h('li', {class: 'pt-rec'},
  h('div', {class: 'pt-dev-head'}, h('b', {text: r.host}), h('span', {class: 'pt-chip', text: KIND[r.kind] || r.kind}),
   h('a', {class: 'pt-button secondary pt-play', href: '/portal/player.html?id=' + encodeURIComponent(r.id), target: '_blank', rel: 'noopener', text: 'Play'})),
  h('p', {class: 'pt-muted', text: when(r.start) + ' · ' + length(r.duration) + (r.operator ? ' · technician ' + r.operator : '') + (r.truncated ? ' · stops early' : '') + ' · available until ' + when(r.expires)}),
  r.note ? h('p', {class: 'pt-note', text: r.note}) : null);
 const draw = () => { const q = filter.value.trim().toLowerCase(); const rows = d.recordings.filter(x => !q || (x.host + ' ' + (x.operator || '') + ' ' + (x.note || '')).toLowerCase().includes(q));
  list.replaceChildren(...(rows.length ? rows.map(row) : [h('li', {class: 'pt-muted', text: d.recordings.length ? 'No recording matches.' : 'Your IT team has not shared any session recordings with you.'})])); };
 filter.addEventListener('input', draw); draw();
 return [h('h1', {text: 'Session recordings'}),
  h('p', {class: 'pt-muted', text: 'Recordings of remote sessions on your devices that your IT team shared with you. They show what the technician saw; keystrokes and file contents are never recorded.'}),
  filter, list];
}
function ticketRow(t) {
 return h('li', {class: 'pt-ticket'}, h('a', {href: '#ticket/' + t.id},
  h('div', {class: 'pt-dev-head'}, h('b', {text: '#' + t.id + ' ' + t.subject}), statusChip(t.status)),
  h('p', {class: 'pt-muted', text: (t.device ? t.device + ' · ' : '') + 'updated ' + ago(t.updated)})));
}
async function tickets() {
 const d = await call('tickets');
 const kids = [h('h1', {text: 'Tickets'})];
 if (d.can_open) {
  const subject = h('input', {type: 'text', maxlength: 160, required: true});
  const desc = h('textarea', {rows: 5, maxlength: 8000, placeholder: 'What happened, since when, and what you already tried'});
  const prio = h('select', {}, ...d.priorities.map(p => h('option', {value: p, text: PRIO[p] || p})));
  prio.value = 'normal';
  const dev = h('select', {}, h('option', {value: '', text: 'No device / not sure'}), ...d.devices.map(n => h('option', {value: n, text: n})));
  const m = msgLine();
  const form = h('form', {class: 'pt-form'}, h('label', {}, 'Subject', subject), h('label', {}, 'Description', desc),
   h('div', {class: 'pt-row'}, h('label', {}, 'Urgency', prio), h('label', {}, 'Device', dev)), h('button', {type: 'submit', class: 'pt-button', text: 'Open ticket'}), m);
  form.addEventListener('submit', e => { e.preventDefault(); busy(form, async () => {
   try { const r = await call('tickets', {action: 'open', subject: subject.value, description: desc.value, priority: prio.value, device: dev.value}); location.hash = '#ticket/' + r.id; }
   catch (x) { say(m, x.message, true); }
  }); });
  kids.push(h('details', {class: 'pt-card pt-new'}, h('summary', {text: 'Open a new ticket'}), form));
 }
 kids.push(h('section', {class: 'pt-card'}, d.tickets.length ? h('ul', {class: 'pt-list'}, ...d.tickets.map(ticketRow))
  : h('p', {class: 'pt-muted', text: 'No tickets yet. Tickets you open here, and tickets your IT team shares with you, appear in this list.'})));
 return kids;
}
async function ticket(id) {
 const t = await call('tickets?id=' + encodeURIComponent(id));
 const kids = [h('a', {href: '#tickets', class: 'pt-link', text: '← All tickets'}),
  h('h1', {text: '#' + t.id + ' ' + t.subject}),
  h('p', {class: 'pt-meta'}, statusChip(t.status), ' ', (PRIO[t.priority] || t.priority) + ' · opened ' + when(t.created) + (t.opened_by ? ' by ' + t.opened_by.replace(/ \(client portal\)$/, '') : '') + (t.device ? ' · ' + t.device : ''))];
 const conv = h('ol', {class: 'pt-conv'});
 if (t.description) conv.append(h('li', {'data-from': 'client'}, h('div', {class: 'pt-conv-head', text: 'Your request · ' + when(t.created)}), h('p', {text: t.description})));
 for (const m of t.messages) conv.append(h('li', {'data-from': m.from_client ? 'client' : 'it'},
  h('div', {class: 'pt-conv-head', text: (m.from_client ? m.author.replace(/ \(client portal\)$/, '') : m.author + ' (IT team)') + ' · ' + when(m.at)}), h('p', {text: m.text})));
 if (!conv.children.length) conv.append(h('li', {class: 'pt-muted', text: 'No messages yet.'}));
 kids.push(h('section', {class: 'pt-card'}, conv));
 if (t.can_reply && t.status !== 'closed') {
  const text = h('textarea', {rows: 4, maxlength: 8000, required: true, placeholder: t.status === 'waiting' ? 'Your IT team is waiting for your answer' : 'Add a reply'});
  const m = msgLine();
  const form = h('form', {class: 'pt-form'}, h('label', {}, 'Reply', text), h('button', {type: 'submit', class: 'pt-button', text: 'Send reply'}), m);
  form.addEventListener('submit', e => { e.preventDefault(); busy(form, async () => {
   try { await call('tickets', {action: 'reply', id: t.id, text: text.value}); render(); } catch (x) { say(m, x.message, true); }
  }); });
  kids.push(h('section', {class: 'pt-card'}, form));
 }
 return kids;
}
async function account() {
 const cur = h('input', {type: 'password', autocomplete: 'current-password', required: true, maxlength: 256});
 const pw = h('input', {type: 'password', autocomplete: 'new-password', minlength: 12, maxlength: 256, required: true});
 const pw2 = h('input', {type: 'password', autocomplete: 'new-password', minlength: 12, maxlength: 256, required: true});
 const m = msgLine();
 const form = h('form', {class: 'pt-form'}, h('label', {}, 'Current password', cur), h('label', {}, 'New password (at least 12 characters)', pw), h('label', {}, 'New password again', pw2),
  h('button', {type: 'submit', class: 'pt-button', text: 'Change password'}), m);
 form.addEventListener('submit', e => { e.preventDefault(); busy(form, async () => {
  if (pw.value !== pw2.value) { say(m, 'The two new passwords are not the same.', true); return; }
  try { await call('password', {current: cur.value, new: pw.value}); cur.value = pw.value = pw2.value = ''; say(m, 'Password changed. You were signed out everywhere else.'); }
  catch (x) { say(m, x.message, true); }
 }); });
 return [h('h1', {text: 'Account'}),
  h('section', {class: 'pt-card'}, h('dl', {class: 'pt-dl'}, h('dt', {text: 'Name'}), h('dd', {text: me.name}), h('dt', {text: 'E-mail address'}), h('dd', {text: me.email}),
   h('dt', {text: 'Company'}), h('dd', {text: me.client}), h('dt', {text: 'Tickets'}), h('dd', {text: me.can_tickets ? 'You can open tickets and reply' : 'You can read tickets'}),
   h('dt', {text: 'Signed in until'}), h('dd', {text: when(me.expires)})),
   h('p', {class: 'pt-muted', text: 'New phone, or lost your authenticator app and recovery codes? Ask your IT team for a new invitation link.'})),
  h('section', {class: 'pt-card'}, h('h2', {text: 'Change your password'}), form)];
}
async function render() {
 const hash = location.hash.slice(1);
 const m = /^ticket\/(\d{1,9})$/.exec(hash);
 view = m ? 'tickets' : (['overview', 'devices', 'tickets', 'recordings', 'account'].includes(hash) ? hash : 'overview');
 shell(true);
 try {
  const kids = m ? await ticket(m[1]) : await ({overview, devices, tickets, recordings, account})[view]();
  main.replaceChildren(...kids);
 } catch (x) {
  if (x.status === 401) { me = null; signIn('Your session ended. Sign in again.'); return; }
  main.replaceChildren(h('section', {class: 'pt-card'}, h('h1', {text: 'Something went wrong'}), h('p', {text: x.message}),
   h('button', {type: 'button', class: 'pt-button', text: 'Try again', onclick: render})));
 }
}
async function start() {
 try { me = await call('me'); } catch (x) { me = null; if (x.status === 401) signIn(); else main.replaceChildren(h('section', {class: 'pt-card pt-narrow'}, h('h1', {text: 'Client portal'}), h('p', {text: x.message}))); return; }
 render();
}
$('pt-signout').addEventListener('click', async () => { try { await call('logout', {}); } catch (e) { /* signed out anyway */ } me = null; location.hash = ''; signIn('You are signed out.'); });
window.addEventListener('hashchange', () => { if (/^#invite=/.test(location.hash)) invite(location.hash.slice(8)); else if (me) render(); });
document.addEventListener('visibilitychange', () => { if (!document.hidden && me && ['overview', 'devices'].includes(view) && !main.querySelector('form:focus-within')) render(); });
if (/^#invite=/.test(location.hash)) invite(location.hash.slice(8)); else start();
})();
