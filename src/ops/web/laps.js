/* HX LOCAL ADMIN PASSWORDS 1.0.0: a unique local administrator password per Windows and Linux device (LAPS-style).
 *  - Security > Local admin passwords (#local-admin): every device, its managed account, when its password changed and
 *    changes next, the policy (Administrators change it), Show and Change now.
 *  - Device page, Security tab: the "Local administrator password" card (#hd-laps), with the earlier passwords.
 * Data and changes go through the Remote broker (/updates/remote/laps/api/), which checks the role (Local admin passwords
 * to look, Change local admin passwords to change one, Show local admin passwords to reveal one) and writes every
 * request to the audit log. The browser never sends a password: the server makes each one and stores it before the
 * device uses it. A shown password hides itself again after a minute. */
(() => {
'use strict';
const API = '/updates/remote/laps/api/';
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
const when = t => Number.isFinite(t) && t > 0 ? new Date(t * 1000).toLocaleString(undefined, {year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit'}) : '—';
const ago = t => { if (!Number.isFinite(t) || t <= 0) return '—'; const s = Math.max(0, Date.now() / 1000 - t); return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 172800 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' days ago'; };
const inT = t => { if (!Number.isFinite(t) || t <= 0) return '—'; const s = t - Date.now() / 1000; return s <= 0 ? 'due now' : s < 5400 ? 'in ' + Math.max(1, Math.round(s / 60)) + ' min' : s < 172800 ? 'in ' + Math.round(s / 3600) + ' h' : 'in ' + Math.round(s / 86400) + ' days'; };
const ro = () => typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true;
const DEVICE = /^#device\/([A-Za-z0-9][A-Za-z0-9-]{0,63})\//;
const deviceName = () => { const m = DEVICE.exec(location.hash); return m ? m[1].toUpperCase() : null; };
const securityOpen = () => { const p = document.querySelector('#device [data-hd-panel="security"]'); return p && !p.hidden; };
const PLATFORM = {windows: 'Windows', linux: 'Linux', macos: 'macOS'};
const REASON = {first: 'First password', schedule: 'Scheduled', manual: 'Changed by hand', after_reveal: 'After it was shown'};
const STATE = {current: ['ok', 'Current'], unconfirmed: ['warn', 'Unconfirmed'], pending: ['muted', 'Changing…'], previous: ['muted', 'Previous']};
const accountName = (acc, kind) => acc ? acc : kind === 'windows' ? 'Administrator (built-in)' : kind === 'linux' ? 'root' : '—';

async function call(path, body, method) {
 const r = await fetch(API + path, method === 'GET' ? {credentials: 'same-origin', cache: 'no-store'} :
  {method: 'POST', credentials: 'same-origin', cache: 'no-store', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body || {})});
 let j = {};
 try { j = await r.json(); } catch (e) { /* not JSON */ }
 if (r.status === 401) { location.replace('/auth/'); throw Error('Signed out'); }
 if (!r.ok) throw Error(j.error || (r.status === 403 ? 'Not allowed for your role' : 'Request failed (' + r.status + ')'));
 return j;
}
const pill = (level, text) => h('span', {class: 'es-pill es-' + level, text});
const button = (text, fn, title, danger) => h('button', {type: 'button', class: 'button secondary es-btn' + (danger ? ' es-danger' : ''), text, title, onclick: fn});
const change = node => node ? h('span', {'data-hx-change': true}, node) : null;
function table(heads, rows, empty) {
 if (!rows.length) return h('p', {class: 'hd-empty muted', text: empty || 'Nothing to show.'});
 return h('div', {class: 'hd-table-wrap'}, h('table', {class: 'hd-table'}, h('thead', {}, h('tr', {}, heads.map(x => h('th', {scope: 'col', text: x})))),
  h('tbody', {}, rows.map(r => h('tr', {}, r.map(v => h('td', {}, v instanceof Node ? v : (v === null || v === undefined || v === '' ? '—' : String(v)))))))));
}
const statePill = s => { const [lvl, txt] = STATE[s] || ['muted', s]; return pill(lvl, txt); };

// A shown password: one at a time, on the page or card that asked for it, hidden again after a minute.
let shown = null, hideTimer = null;
function revealBox(where) {
 if (!shown || shown.where !== where) return null;
 const p = shown.data;
 return h('div', {class: 'es-reveal lp-reveal', role: 'status'},
  h('div', {}, h('b', {text: 'Local administrator password · ' + p.host + ' · ' + accountName(p.account, p.platform)}),
   h('span', {class: 'es-sub', text: ' ' + (STATE[p.state] || [, p.state])[1] + (p.confirmed ? ', set ' + when(p.confirmed) : '')})),
  h('code', {class: 'es-key', text: p.password}),
  h('div', {class: 'es-actions'}, button('Copy', () => navigator.clipboard?.writeText(p.password).then(() => note(where, 'Copied')).catch(() => note(where, 'Copy it by hand', true))),
   button('Hide', () => { shown = null; redraw(); })),
  h('p', {class: 'es-sub', text: 'Your request is in the audit log. This hides itself in a minute.' + (p.after_reveal_hours ? ' The password changes again ' + p.after_reveal_hours + ' h after it was shown.' : '')}));
}
async function reveal(where, host, row, after) {
 if (!confirm('Show the local administrator password (' + accountName(row.account, row.platform) + ') of ' + host + '? Your request is written to the audit log.')) return;
 note(where, 'Asking for the password…');
 try {
  const data = await call('reveal', {host, id: row.id});
  data.after_reveal_hours = after || 0;
  shown = {where, data}; note(where, '');
  clearTimeout(hideTimer); hideTimer = setTimeout(() => { shown = null; redraw(); }, 60000);
 } catch (e) { note(where, e.message, true); }
 await reload(where);
}
async function rotate(where, host, needsApproval) {
 if (!confirm('Give ' + host + ' a new local administrator password now? The new password is stored here first, then set on the device. Anyone using the old one is signed out at their next sign-in.')) return;
 note(where, 'Changing the password on ' + host + '…' + (needsApproval ? '' : ' (Windows opens an agent PowerShell session; this takes a few seconds)'));
 try { const j = await call('rotate', {host}); note(where, j.message || 'Password changed'); }
 catch (e) { note(where, e.message, true); }
 await reload(where);
}
const notes = {};
function note(where, text, isBad) { notes[where] = {text: text || '', bad: !!isBad}; const m = $(where === 'page' ? 'lp-msg' : 'lpc-msg'); if (m) { m.textContent = text || ''; m.className = 'es-msg' + (isBad ? ' es-bad' : ''); } }
async function reload(where) { if (where === 'page') await page(); else await loadCard(); }
function redraw() { drawPage(); drawCard(); }

// ------------------------------------------------------------------------------------------------- device card
let C = null, live = null, host = null, cbusy = false, seq = 0, lastErr = '';
async function loadCard() {
 if (!host) return;
 const my = ++seq;
 try { const s = await call('state?host=' + encodeURIComponent(host), null, 'GET'); if (my === seq) { C = s; lastErr = ''; } }
 catch (e) { if (my === seq) { C = null; lastErr = e.message; } }
 if (my === seq) drawCard();
}
async function checkLive() {
 if (!C || !C.available || cbusy) return;
 const my = seq; cbusy = true; note('card', 'Asking the device…');
 try { const d = await call('status', {host}); if (my === seq) { live = d; note('card', ''); } }
 catch (e) { if (my === seq) note('card', e.message, true); }
 finally { cbusy = false; }
 if (my === seq) drawCard();
}
function liveRow() {
 if (!live) return null;
 const a = live.account || {};
 if (live.domain_controller) return h('p', {class: 'es-note', text: 'This device is a domain controller: it has no local accounts, so no password is managed here.'});
 if (!a.exists) return h('p', {class: 'es-note es-bad', text: 'The account ' + accountName(a.name, C.kind) + ' does not exist on the device' + (C.policy && C.policy.create_account ? '; it is created at the next change.' : '. Create it, or turn on "Create the account when it is missing" in the policy.')});
 return h('div', {class: 'hdx-stats'}, h('div', {class: 'hdx-stat'}, h('span', {text: 'On the device'}), h('b', {text: a.name || '—'})),
  h('div', {class: 'hdx-stat'}, h('span', {text: 'Account'}), a.enabled === false ? pill('warn', 'Disabled') : pill('ok', 'Enabled')),
  h('div', {class: 'hdx-stat'}, h('span', {text: 'Administrator'}), a.administrator ? pill('ok', 'Yes') : pill('warn', 'No')),
  h('div', {class: 'hdx-stat'}, h('span', {text: 'Password set on the device'}), h('b', {text: ago(a.last_set)})));
}
function drawCard() {
 const box = $('hd-laps');
 if (!box) return;
 const head = h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Local administrator password'}), h('p', {text: 'A unique password for this device, changed on a schedule and kept encrypted on this server'})),
  h('div', {class: 'es-head'}, h('span', {id: 'lpc-msg', class: 'es-msg' + (notes.card && notes.card.bad ? ' es-bad' : ''), text: (notes.card || {}).text || ''}),
   C && C.available && C.can_view ? button(live ? 'Check again' : 'Check account', checkLive, 'Ask the device about the account now') : null));
 const card = (...body) => box.replaceChildren(h('article', {class: 'panel hd-panel es-card lp-card'}, head, ...body));
 if (!C) return card(h('p', {class: 'hd-empty muted', text: lastErr || 'Loading…'}));
 if (!C.can_view) return card(h('p', {class: 'hd-empty muted', text: 'Your role does not include Local admin passwords. Ask a HyperX RMM administrator.'}));
 if (!C.supported && !C.passwords.length) return card(h('p', {class: 'hd-empty muted', text: C.kind === 'macos' ? 'Local administrator passwords are managed on Windows and Linux devices. Macs are not covered yet.' : 'Local administrator passwords are managed on Windows and Linux devices that HyperX RMM can reach.'}));
 const cur = C.passwords.find(p => p.state === 'current');
 const dev = C.device;
 const parts = [];
 if (!C.available) parts.push(h('p', {class: 'es-note', text: 'The device cannot be reached now: ' + (C.reason || 'not available') + '. Stored passwords can still be shown.'}));
 parts.push(h('div', {class: 'hdx-stats'},
  h('div', {class: 'hdx-stat'}, h('span', {text: 'Account'}), h('b', {text: accountName(cur ? cur.account : C.account, C.kind)})),
  h('div', {class: 'hdx-stat'}, h('span', {text: 'Password'}), cur ? pill('ok', 'Managed') : pill(C.managed && C.policy.enabled ? 'warn' : 'muted', C.managed && C.policy.enabled ? 'Waiting for its first change' : 'Not managed yet')),
  h('div', {class: 'hdx-stat'}, h('span', {text: 'Changed'}), h('b', {text: cur ? ago(cur.confirmed) : '—'})),
  h('div', {class: 'hdx-stat'}, h('span', {text: 'Next change'}), h('b', {text: C.next_change ? inT(C.next_change) : C.managed && C.policy.enabled ? 'when it is online' : 'by hand'})),
  dev && !dev.ok ? h('div', {class: 'hdx-stat'}, h('span', {text: 'Last try'}), pill(dev.skipped ? 'muted' : 'bad', (dev.skipped ? 'Skipped ' : 'Failed ') + ago(dev.tried))) : null));
 if (dev && !dev.ok) parts.push(h('p', {class: 'es-note es-bad', text: dev.message}));
 parts.push(liveRow());
 parts.push(h('div', {class: 'es-bar'},
  cur && C.can_reveal && !ro() ? button('Show password', () => reveal('card', host, cur, C.policy && C.policy.after_reveal_hours), 'Written to the audit log' + (C.reveal_needs_approval ? '; needs a second person\'s approval' : '')) : null,
  C.can_rotate && !ro() && C.available ? change(button(cur ? 'Change now' : 'Set a managed password now', () => rotate('card', host, C.rotate_needs_approval), 'Make a new password, store it, then set it on the device' + (C.rotate_needs_approval ? ' (needs a second person\'s approval)' : ''))) : null,
  h('a', {href: '#local-admin', class: 'es-sub', text: 'All devices and the policy →'})));
 parts.push(revealBox('card'));
 const rows = C.passwords.filter(p => p !== cur);
 if (rows.length) parts.push(h('h3', {class: 'es-h3', text: 'Earlier and unconfirmed passwords'}), table(['State', 'Account', 'Made', 'Why', 'Shown', ''], rows.map(p => [statePill(p.state),
  accountName(p.account, p.platform), when(p.created) + ' · ' + p.created_by, REASON[p.reason] || p.reason,
  p.reveals ? p.reveals + '× · last ' + p.last_revealed_by + ' ' + ago(p.last_revealed) : 'Never',
  h('span', {class: 'es-actions'}, C.can_reveal && !ro() ? button('Show', () => reveal('card', host, p, 0), 'Written to the audit log') : null,
   C.can_delete && !ro() && p.state !== 'pending' ? change(button('Delete', () => del(p), 'Delete this earlier password for good', true)) : null)])));
 if (rows.some(p => p.state === 'unconfirmed')) parts.push(h('p', {class: 'es-note', text: 'An unconfirmed password was sent to the device but its answer never came back. It may be the password in use now: try it if the current one is refused. The next confirmed change turns it into a previous password.'}));
 card(...parts);
}
async function del(p) {
 if (!confirm('Delete this earlier password of ' + host + ' for good? A disk image or backup from that time may still need it.')) return;
 try { await call('delete', {host, id: p.id}); note('card', 'Password deleted'); }
 catch (e) { note('card', e.message, true); }
 await loadCard();
}
function route() {
 const name = deviceName();
 if (!$('hd-laps')) return;
 if (name !== host) { host = name; C = live = null; if (shown && shown.where === 'card') shown = null; notes.card = null; seq++; if (host) drawCard(); }
 if (host && securityOpen() && !C) loadCard();
}
document.addEventListener('click', e => { if (e.target.closest('#device [data-hd-tab="security"]')) setTimeout(route, 0); });
window.addEventListener('hashchange', () => setTimeout(route, 0));
setTimeout(route, 0);

// --------------------------------------------------------------------------------------- Local admin passwords page
let F = null, fbusy = false;
async function page() {
 if (location.hash !== '#local-admin' || fbusy || !$('lp-body')) return;
 fbusy = true;
 try { F = await call('list', {}); if (!notes.page || !notes.page.bad) note('page', (notes.page || {}).text || ''); }
 catch (e) { F = null; note('page', e.message, true); }
 finally { fbusy = false; }
 drawPage();
}
function status(d) {
 const t = d.last_try;
 if (!d.current && t && !t.ok) return pill(t.skipped ? 'muted' : 'bad', t.skipped ? 'Skipped' : 'Failed');
 if (d.unconfirmed) return pill('warn', 'Unconfirmed');
 if (d.current && Number.isFinite(d.next_change) && d.next_change <= Date.now() / 1000) return pill('warn', 'Due');
 if (d.current) return pill('ok', 'Managed');
 if (d.kind !== 'windows' && d.kind !== 'linux') return pill('muted', 'Not supported');
 return d.managed && F.policy.enabled ? pill('warn', 'Waiting') : pill('muted', 'Not managed');
}
function drawPage() {
 const body = $('lp-body'); if (!body || !F) return;
 const pol = F.policy, devs = F.devices;
 const supported = devs.filter(d => d.kind === 'windows' || d.kind === 'linux');
 const managed = supported.filter(d => d.current).length;
 const failed = devs.filter(d => d.last_try && !d.last_try.ok && !d.last_try.skipped).length;
 const unconf = devs.filter(d => d.unconfirmed).length;
 const waiting = supported.filter(d => !d.current && d.managed && d.enrolled).length;
 const kpi = (label, value, detail, level) => h('article', {class: 'card kpi', 'data-level': level}, h('div', {class: 'label', text: label}), h('div', {class: 'value', text: value}), h('div', {class: 'detail', text: detail}));
 $('lp-kpis').replaceChildren(kpi('Managed devices', managed + ' / ' + supported.length, 'Windows and Linux devices with a stored password', managed && managed === supported.length ? 'healthy' : managed ? 'warning' : 'unknown'),
  kpi('Schedule', pol.enabled ? 'Every ' + pol.days + ' days' : 'Off', pol.enabled ? (waiting ? waiting + ' device' + (waiting === 1 ? '' : 's') + ' waiting for a first change' : 'every covered device has a password') : 'passwords change only by hand', pol.enabled ? 'healthy' : 'unknown'),
  kpi('Last change failed', String(failed), failed ? 'tried again every 6 hours' : 'no problems', failed ? 'warning' : 'healthy'),
  kpi('Unconfirmed', String(unconf), unconf ? 'the device did not answer; both passwords are kept' : 'every change was confirmed', unconf ? 'warning' : 'healthy'));
 drawPolicy();
 const q = ($('lp-search').value || '').trim().toLowerCase(), f = $('lp-filter').value;
 const keep = d => (!q || d.host.toLowerCase().includes(q) || String(d.account || '').toLowerCase().includes(q)) &&
  (!f || (f === 'managed' && d.current) || (f === 'attention' && ((d.last_try && !d.last_try.ok && !d.last_try.skipped) || d.unconfirmed)) ||
   (f === 'unmanaged' && !d.current && (d.kind === 'windows' || d.kind === 'linux')));
 const link = name => h('a', {href: '#device/' + encodeURIComponent(name) + '/agents', text: name, title: 'Open the device (its Security tab has the password history)'});
 const rows = devs.filter(keep).map(d => [link(d.host), PLATFORM[d.kind] || '—', accountName(d.current ? d.current.account : d.account, d.kind), status(d),
  d.current ? h('span', {title: when(d.current.confirmed) + ' · ' + (REASON[d.current.reason] || d.current.reason) + ' · ' + d.current.created_by}, ago(d.current.confirmed)) : '—',
  d.next_change ? inT(d.next_change) : d.current ? 'by hand' : '—',
  d.last_try && !d.last_try.ok ? h('span', {class: d.last_try.skipped ? 'es-sub' : 'es-bad', title: d.last_try.message, text: ago(d.last_try.tried) + ' · ' + d.last_try.message.slice(0, 80)}) : d.last_try ? ago(d.last_try.tried) : '—',
  h('span', {class: 'es-actions'},
   d.current && d.can_reveal && !ro() ? button('Show', () => reveal('page', d.host, d.current, pol.after_reveal_hours), 'Written to the audit log' + (F.reveal_needs_approval ? '; needs a second person\'s approval' : '')) : null,
   d.can_rotate && !ro() && d.enrolled && !(d.last_try && d.last_try.skipped && !d.current) && (d.kind === 'windows' || d.kind === 'linux') && !F.off ? change(button(d.current ? 'Change now' : 'Set now', () => rotate('page', d.host, F.rotate_needs_approval), 'Make a new password, store it, then set it on the device')) : null)]);
 body.replaceChildren(...[revealBox('page'), table(['Device', 'Platform', 'Account', 'State', 'Changed', 'Next change', 'Last try', ''], rows,
  q || f ? 'No device matches the filter.' : 'No Windows or Linux devices yet. Enrolled devices appear here.')].filter(Boolean));
}
let editing = false;
function drawPolicy() {
 const box = $('lp-policy'); if (!box || !F) return;
 if (editing && box.querySelector('form')) return;   // do not throw away what an Administrator is typing
 const pol = F.policy, groups = new Map((F.groups || []).map(g => [g.id, g.name]));
 const scope = (pol.platforms.length === 2 ? 'Windows and Linux' : pol.platforms.map(p => PLATFORM[p]).join('') || 'no') + ' devices' +
  (pol.groups.length ? ' in ' + pol.groups.map(g => groups.get(g) || 'group #' + g).join(', ') : '');
 const lines = [
  ['Schedule', pol.enabled ? 'On: every ' + pol.days + ' days, up to ' + pol.per_round + ' devices every 10 minutes' : 'Off: passwords change only with Change now'],
  ['Covers', scope],
  ['Windows account', pol.windows_account || 'The built-in Administrator (found by its SID, also when renamed)'],
  ['Linux account', pol.linux_account],
  ['Missing account', pol.create_account ? 'Created, and made an administrator' : 'Reported; not created'],
  ['Password', pol.length + ' characters: upper and lower case letters, digits and symbols'],
  ['After it is shown', pol.after_reveal_hours ? 'Changed again ' + pol.after_reveal_hours + ' h later' : 'Kept until the next scheduled change']];
 const saved = F.saved && F.saved.saved ? h('p', {class: 'es-sub', text: 'Saved ' + when(F.saved.saved) + ' by ' + F.saved.saved_by}) : null;
 box.replaceChildren(h('div', {class: 'lp-policy-head'}, h('h2', {text: 'Policy'}), F.can_policy && !ro() ? change(button('Edit policy', () => { editing = true; policyForm(); })) : null),
  h('dl', {class: 'lp-dl'}, lines.flatMap(([k, v]) => [h('dt', {text: k}), h('dd', {text: v})])), ...[saved,
  F.off ? h('p', {class: 'es-note es-bad', text: 'Password changes are turned off on this server (/etc/hyperx-rmm/remote/local-admin.disabled). Stored passwords can still be shown.'}) : null].filter(Boolean));
}
function policyForm() {
 const box = $('lp-policy'), pol = F.policy;
 const num = (v, min, max) => h('input', {type: 'number', min, max, step: 1, value: String(v), required: true});
 const enabled = h('input', {type: 'checkbox', checked: pol.enabled});
 const days = num(pol.days, 1, 365), length = num(pol.length, 14, 64), per = num(pol.per_round, 1, 50), after = num(pol.after_reveal_hours, 0, 168);
 const win = h('input', {type: 'checkbox', checked: pol.platforms.includes('windows')}), lin = h('input', {type: 'checkbox', checked: pol.platforms.includes('linux')});
 const wacc = h('input', {type: 'text', maxlength: 20, value: pol.windows_account, placeholder: 'Empty: the built-in Administrator'});
 const lacc = h('input', {type: 'text', maxlength: 32, value: pol.linux_account, placeholder: 'root'});
 const create = h('input', {type: 'checkbox', checked: pol.create_account});
 const groups = h('select', {multiple: true, size: Math.min(6, Math.max(3, (F.groups || []).length)), 'aria-label': 'Device groups'},
  (F.groups || []).map(g => h('option', {value: String(g.id), text: g.name, selected: pol.groups.includes(g.id)})));
 const err = h('p', {class: 'es-msg es-bad', role: 'status'});
 const form = h('form', {class: 'es-form lp-form', onsubmit: async e => {
  e.preventDefault();
  const body = {enabled: enabled.checked, days: +days.value, length: +length.value, per_round: +per.value, after_reveal_hours: +after.value,
   platforms: [win.checked && 'windows', lin.checked && 'linux'].filter(Boolean), groups: [...groups.selectedOptions].map(o => +o.value),
   windows_account: wacc.value.trim(), linux_account: lacc.value.trim(), create_account: create.checked};
  if (body.enabled && !F.policy.enabled && !confirm('Turn on scheduled changes? Every covered device gets a new local administrator password when it is next online, and every ' + body.days + ' days after that.')) return;
  try { await call('policy', {policy: body}); editing = false; note('page', 'Policy saved'); await page(); }
  catch (x) { err.textContent = x.message; }
 }},
  h('label', {class: 'es-wide lp-check'}, enabled, 'Change passwords on a schedule'),
  h('label', {}, 'Change every (days)', days), h('label', {}, 'Password length', length),
  h('label', {}, 'Devices per 10-minute round', per), h('label', {}, 'Change again after it was shown (hours, 0 = no)', after),
  h('fieldset', {class: 'lp-fs'}, h('legend', {text: 'Platforms'}), h('label', {class: 'lp-check'}, win, 'Windows'), h('label', {class: 'lp-check'}, lin, 'Linux')),
  h('label', {}, 'Only these device groups (none selected: every device)', (F.groups || []).length ? groups : h('span', {class: 'es-sub', text: 'No device groups yet.'})),
  h('label', {}, 'Windows account', wacc), h('label', {}, 'Linux account', lacc),
  h('label', {class: 'es-wide lp-check'}, create, 'Create the account when it is missing (and make it an administrator)'),
  h('p', {class: 'es-wide es-note', text: 'Domain controllers are skipped: they have no local accounts. Macs are not covered yet.'}),
  h('div', {class: 'es-wide es-actions'}, h('button', {type: 'submit', class: 'button es-btn', text: 'Save policy'}), button('Cancel', () => { editing = false; drawPolicy(); }), err));
 box.replaceChildren(h('div', {class: 'lp-policy-head'}, h('h2', {text: 'Policy'})), form);
}
if ($('lp-search')) $('lp-search').addEventListener('input', drawPage);
if ($('lp-filter')) $('lp-filter').addEventListener('change', drawPage);
if ($('lp-refresh')) $('lp-refresh').addEventListener('click', () => { note('page', ''); page(); });
window.addEventListener('hashchange', () => setTimeout(page, 0));
setTimeout(page, 300);
setInterval(() => { if (!document.hidden && !editing) page(); }, 60000);
})();
