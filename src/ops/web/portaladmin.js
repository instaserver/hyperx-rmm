/* HX PORTAL 1.0: Client portal & mobile app (#portal).
 * Administrators turn the client portal (/portal/) on, set its title and support contacts, and create portal accounts
 * for the people at a client: each account gets a one-time invitation link (shown once, valid three days). The page
 * also shows the technicians' phone app (/m/) with a QR code to open it on a phone.
 * Data: GET /api/portal (hxportal.admin_view), changes: POST /api/portal (hxportal.apply, Administrators only). */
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
let S = null, err = '', link = null;
const admin = () => !!(S && S.can_edit) && !(typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true);
const when = t => t ? new Date(t * 1000).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'}) : 'never';
async function load() {
 try {
  const r = await fetch('/api/portal', {cache: 'no-store', credentials: 'same-origin'});
  if (!r.ok) throw Error(r.status === 403 ? 'Not available to your role' : 'The client portal settings cannot be read (' + r.status + ')');
  S = await r.json(); err = '';
 } catch (e) { err = e.message; }
 render();
}
async function act(msg, body) {
 msg.textContent = 'Saving…'; msg.className = 'pa-msg';
 try {
  const r = await fetch('/api/portal', {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json', 'X-HX-Portal': '1'}, body: JSON.stringify(body)});
  let j = {}; try { j = await r.json(); } catch (e) { /* not JSON */ }
  if (!r.ok) throw Error(j.error || 'The change was not saved (' + r.status + ')');
  if (j.link) link = {email: j.email, url: j.link, expires: j.expires};
  msg.textContent = j.summary || 'Saved';
  await load();
 } catch (e) { msg.textContent = e.message; msg.className = 'pa-msg pa-bad'; }
}
function settingsPanel() {
 const st = S.settings, ro = !admin(), msg = h('span', {class: 'pa-msg', role: 'status'});
 const on = h('input', {type: 'checkbox', checked: st.enabled, disabled: ro});
 const tk = h('input', {type: 'checkbox', checked: st.tickets, disabled: ro});
 const f = k => h('input', {type: k === 'email' ? 'email' : 'text', value: st[k], maxlength: k === 'email' ? 254 : 120, disabled: ro});
 const title = f('title'), phone = f('phone'), email = f('email'), hours = f('hours');
 const welcome = h('textarea', {rows: 3, maxlength: 600, disabled: ro, value: st.welcome});
 const form = h('form', {class: 'pa-form', 'data-hx-change': true},
  h('label', {class: 'pa-check'}, on, ' Turn on the client portal'), h('label', {class: 'pa-check'}, tk, ' Portal accounts may open tickets and reply (each account can still be limited to reading)'),
  h('div', {class: 'pa-row'}, h('label', {}, 'Portal title', title), h('label', {}, 'Support phone', phone), h('label', {}, 'Support e-mail', email), h('label', {}, 'Support hours', hours)),
  h('label', {}, 'Welcome text on the overview', welcome), ro ? null : h('div', {class: 'pa-actions'}, h('button', {type: 'submit', class: 'button', text: 'Save'}), msg));
 form.addEventListener('submit', e => { e.preventDefault(); act(msg, {action: 'settings', settings: {enabled: on.checked, tickets: tk.checked, title: title.value, phone: phone.value, email: email.value, hours: hours.value, welcome: welcome.value}}); });
 const nets = S.networks && S.networks.length ? S.networks.join(' ') : null;
 return h('article', {class: 'panel pa-panel'}, h('h2', {text: 'Client portal'}),
  h('p', {}, 'The people at your clients sign in at ', h('a', {href: S.url, target: '_blank', rel: 'noopener', text: S.url}),
   ' with their own portal account (password and authenticator app) and see only their company\'s devices and tickets. A portal account is not a HyperX RMM user: it never reaches the console, scripts, remote access or any agent.'),
  h('p', {class: 'pa-state', 'data-on': st.enabled ? '1' : '0', text: st.enabled ? 'The client portal is on.' : 'The client portal is off: nobody can sign in to it.'}),
  form,
  h('h3', {text: 'Who can reach it'}),
  h('p', {text: nets ? 'From these networks: ' + nets + '.' : 'Only from the administrator networks (' + (S.admin_networks || []).join(' ') + '), like the console. To let clients sign in from their own offices or from anywhere, run this on the server (the console stays limited to the administrator networks):'}),
  h('pre', {class: 'pa-cmd', text: nets ? 'sudo hyperx-rmm-networks portal --admin-only        # back to the administrator networks\nsudo hyperx-rmm-networks portal "198.51.100.0/24"   # one client office' : 'sudo hyperx-rmm-networks portal "0.0.0.0/0 ::/0"   # anywhere\nsudo hyperx-rmm-networks portal "198.51.100.0/24"  # only a client\'s office'}));
}
function linkBox() {
 if (!link) return null;
 const msg = h('span', {class: 'pa-msg', role: 'status'});
 return h('div', {class: 'pa-link', role: 'alert'}, h('b', {text: 'Invitation link for ' + link.email}),
  h('p', {text: 'Send it to the person yourself (for example by e-mail). It works once, until ' + when(link.expires) + ', and is not shown again: only its fingerprint is stored.'}),
  h('input', {type: 'text', readonly: true, value: link.url, 'aria-label': 'Invitation link', onclick: e => e.target.select()}),
  h('div', {class: 'pa-actions'}, h('button', {type: 'button', class: 'button', text: 'Copy link', onclick: async () => { try { await navigator.clipboard.writeText(link.url); msg.textContent = 'Copied'; } catch (e) { msg.textContent = 'Copy is blocked here: select the link and copy it.'; } }}),
   h('button', {type: 'button', class: 'button secondary', text: 'Done', onclick: () => { link = null; render(); }}), msg));
}
function accountsPanel() {
 const ro = !admin(), msg = h('span', {class: 'pa-msg', role: 'status'});
 const kids = [h('h2', {text: 'Portal accounts'}), linkBox()];
 if (!ro) {
  const client = h('select', {'aria-label': 'Client'}, ...S.clients.map(c => h('option', {value: String(c.id), text: c.name})));
  const name = h('input', {type: 'text', maxlength: 80, required: true, placeholder: 'Jane Doe', 'aria-label': 'Name'});
  const email = h('input', {type: 'email', maxlength: 254, required: true, placeholder: 'jane@example.com', 'aria-label': 'E-mail address'});
  const tk = h('input', {type: 'checkbox', checked: true});
  const form = h('form', {class: 'pa-row pa-new', 'data-hx-change': true}, h('label', {}, 'Client', client), h('label', {}, 'Name', name), h('label', {}, 'E-mail address', email),
   h('label', {class: 'pa-check'}, tk, ' May open tickets'), h('button', {type: 'submit', class: 'button', text: 'Create and get invitation link'}));
  form.addEventListener('submit', e => { e.preventDefault(); act(msg, {action: 'create', client: Number(client.value), name: name.value, email: email.value, tickets: tk.checked}); });
  kids.push(form, msg);
 }
 const rows = S.accounts;
 kids.push(rows.length ? h('div', {class: 'tablewrap'}, h('table', {class: 'pa-table'},
  h('thead', {}, h('tr', {}, ...['Person', 'Client', 'State', 'Tickets', 'Last sign-in', ''].map(t => h('th', {text: t})))),
  h('tbody', {}, ...rows.map(a => h('tr', {},
   h('td', {}, h('b', {text: a.name}), h('br'), h('span', {class: 'pa-muted', text: a.email})),
   h('td', {text: a.client_name}),
   h('td', {}, h('span', {class: 'pa-chip', 'data-state': a.state, text: a.state + (a.locked ? ' (locked 15 min)' : '')}), a.sessions ? h('span', {class: 'pa-muted', text: ' · ' + a.sessions + ' signed in'}) : null),
   h('td', {text: a.tickets ? 'open and reply' : 'read'}),
   h('td', {text: when(a.last_login)}),
   h('td', {class: 'pa-acts'}, ro ? null : [
    h('button', {type: 'button', class: 'button secondary', text: a.state === 'active' ? 'New invitation' : 'Invitation link', title: 'A new link; the password and two-factor are reset', 'data-hx-change': true,
     onclick: () => { if (a.state !== 'active' || confirm('Reset the password and two-factor of ' + a.email + ' and make a new invitation link? Their sessions end.')) act(msg, {action: 'invite', id: a.id}); }}),
    h('button', {type: 'button', class: 'button secondary', text: a.tickets ? 'Read only' : 'Allow tickets', 'data-hx-change': true, onclick: () => act(msg, {action: 'update', id: a.id, tickets: !a.tickets})}),
    a.sessions ? h('button', {type: 'button', class: 'button secondary', text: 'Sign out', 'data-hx-change': true, onclick: () => act(msg, {action: 'signout', id: a.id})}) : null,
    h('button', {type: 'button', class: 'button secondary', text: a.enabled ? 'Turn off' : 'Turn on', 'data-hx-change': true, onclick: () => act(msg, {action: a.enabled ? 'disable' : 'enable', id: a.id})}),
    h('button', {type: 'button', class: 'button secondary pa-danger', text: 'Delete', 'data-hx-change': true,
     onclick: () => { const c = prompt('Type ' + a.email + ' to delete this portal account. Their tickets stay.'); if (c !== null) act(msg, {action: 'delete', id: a.id, confirm: c.trim().toLowerCase()}); }})])))))) :
  h('p', {class: 'pa-muted', text: 'No portal accounts yet.' + (ro ? '' : ' Create one above; the person gets an invitation link to choose a password and set up their authenticator app.')}));
 return h('article', {class: 'panel pa-panel'}, ...kids);
}
function mobilePanel() {
 const url = S.mobile_url || (location.origin + '/m/');
 const qr = h('canvas', {width: 180, height: 180, class: 'pa-qr', 'aria-label': 'QR code to open the mobile app'});
 const draw = () => {
  if (typeof qrcode !== 'function') return false;
  const q = qrcode(0, 'M'); q.addData(url); q.make();
  const n = q.getModuleCount(), size = qr.width, s = Math.floor(size / (n + 8)), off = Math.floor((size - s * n) / 2), x = qr.getContext('2d');
  x.fillStyle = '#fff'; x.fillRect(0, 0, size, size); x.fillStyle = '#000';
  for (let r = 0; r < n; r++) for (let k = 0; k < n; k++) if (q.isDark(r, k)) x.fillRect(off + k * s, off + r * s, s, s);
  return true;
 };
 if (!draw() && !document.querySelector('script[data-hx-qr]')) {
  const sc = document.createElement('script'); sc.src = '/auth/qrcode.js?v=1.0.0'; sc.dataset.hxQr = '1'; sc.onload = () => render(); document.head.append(sc);
 }
 return h('article', {class: 'panel pa-panel pa-mobile'}, h('div', {},
  h('h2', {text: 'HyperX RMM on your phone'}),
  h('p', {}, 'Technicians open ', h('a', {href: '/m/', text: url}), ' on a phone: devices, alerts with acknowledge, approvals, help requests and tickets, with quick device actions. Everything uses your own sign-in and role, so it can do no more than the dashboard lets you.'),
  h('ol', {}, h('li', {text: 'Scan the code with the phone\'s camera, or type the address.'}), h('li', {text: 'Sign in as usual (password and authenticator code).'}),
   h('li', {text: 'Add it to the Home Screen: Share › Add to Home Screen on iPhone and iPad, or the browser menu › Install app on Android.'}),
   h('li', {text: 'Turn on push in the app to get alerts and approval requests.'})),
  h('p', {class: 'pa-muted', text: 'The phone must reach HyperX RMM from an administrator network, for example over your VPN, like the console.'})), qr);
}
function render() {
 const root = $('portal-root');
 if (!root || location.hash !== '#portal') return;
 if (err) { root.replaceChildren(h('article', {class: 'panel'}, h('p', {class: 'pa-bad', text: err}))); return; }
 if (!S) { root.replaceChildren(h('p', {class: 'pa-muted', text: 'Loading…'})); return; }
 root.replaceChildren(settingsPanel(), accountsPanel(), mobilePanel());
}
function onRoute() { if (location.hash === '#portal') { render(); load(); } }
window.addEventListener('hashchange', onRoute);
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', onRoute); else onRoute();
})();
