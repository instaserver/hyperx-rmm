/* HX ACCOUNT SECURITY 1.0: your own account, from the menu under your name in the dashboard. Authenticator apps (more than
 * one), passkeys and hardware security keys, recovery codes, your password and your sessions. Only the signed-in account
 * changes; the Identity service checks every step again. */
'use strict';
(() => {
 const $ = id => document.getElementById(id);
 const SOURCES = {local: 'Local account', ad: 'Active Directory', entra: 'Entra ID', oidc: 'Single sign-on'};
 const KINDS = {device: 'This computer or a phone', key: 'Security key', any: 'Passkey'};
 const when = t => t ? new Date(t * 1000).toLocaleString([], {dateStyle: 'medium', timeStyle: 'short'}) : 'Never';
 const msg = t => { $('message').textContent = t; };
 async function api(path, d) {
  const r = await fetch('/auth/api/' + path, {cache: 'no-store', credentials: 'same-origin',
   ...(d ? {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(d)} : {})});
  const text = r.ok ? '' : (await r.text()).slice(0, 300);
  // A wrong code is a 401 as well: only an ended session goes back to the sign-in page.
  if (r.status === 401 && /^Sign in to HX RMM/.test(text)) { window.top.location.href = '/auth/'; throw Error('Session expired'); }
  if (!r.ok) throw Error(text || 'Request failed (' + r.status + ')');
  return r.json();
 }
 function cell(tr, t) { const c = document.createElement('td'); c.textContent = t; tr.append(c); return c; }
 function button(parent, t, fn, cls) { const b = document.createElement('button'); b.type = 'button'; b.className = 'small ' + (cls || 'secondary'); b.textContent = t; b.onclick = fn; parent.append(b); return b; }
 function status(items) {
  $('who-status').replaceChildren(...items.map(([on, t]) => { const li = document.createElement('li'); li.className = on ? 'ok' : 'off'; li.textContent = t; return li; }));
 }
 function hold(form, fn) {
  return async e => {
   e.preventDefault(); const b = form.querySelector('button[type=submit]'); b.disabled = true; msg('');
   try { await fn(); } catch (err) { msg(err.message); } finally { b.disabled = false; }
  };
 }
 function drawQR(text) {
  const c = $('qr'); if (typeof qrcode !== 'function') { c.hidden = true; return; }
  const q = qrcode(0, 'M'); q.addData(text); q.make();
  const n = q.getModuleCount(), size = c.width, s = Math.floor(size / (n + 8)), off = Math.floor((size - s * n) / 2), x = c.getContext('2d');
  x.fillStyle = '#fff'; x.fillRect(0, 0, size, size); x.fillStyle = '#000';
  for (let r = 0; r < n; r++) for (let k = 0; k < n; k++) if (q.isDark(r, k)) x.fillRect(off + k * s, off + r * s, s, s);
  c.hidden = false;
 }
 // Passkeys: the browser's WebAuthn calls take binary values; the server sends and expects base64url.
 const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
 const unb64 = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((s.length + 3) % 4)), c => c.charCodeAt(0));
 async function create(o) {
  const c = await navigator.credentials.create({publicKey: {...o, challenge: unb64(o.challenge), user: {...o.user, id: unb64(o.user.id)},
   excludeCredentials: o.excludeCredentials.map(x => ({...x, id: unb64(x.id)}))}});
  // credProps says whether the passkey is discoverable, which signing in without the password needs (null: the browser does not say).
  const rk = (c.getClientExtensionResults && c.getClientExtensionResults().credProps || {}).rk;
  return {credential: {id: b64(c.rawId), clientDataJSON: b64(c.response.clientDataJSON), attestationObject: b64(c.response.attestationObject)}, discoverable: typeof rk === 'boolean' ? rk : null};
 }

 let me = null;
 async function refresh() {
  try { me = await api('account'); } catch (e) { msg(e.message); return; }
  $('who-name').textContent = me.display ? me.display + ' (' + me.user + ')' : me.user;
  $('who-line').textContent = [SOURCES[me.source] || me.source, me.role, me.last_login ? 'last sign-in ' + when(me.last_login) : ''].filter(Boolean).join(' · ');
  $('own-factors').hidden = !me.own_factors || !me.two_factor;
  $('lost-panel').hidden = !me.own_factors || !me.two_factor;
  $('pw-panel').hidden = !me.password;
  const sso = $('sso-note');
  sso.hidden = me.own_factors;
  if (!me.own_factors) sso.textContent = 'You sign in with ' + (me.source === 'entra' ? 'Microsoft Entra ID' : 'your organization\'s sign-in provider') +
   '. Your password, two-factor sign-in and passkeys are managed there, not in HX RMM.';
  if (me.own_factors) status([[me.two_factor, me.apps.length + ' authenticator app' + (me.apps.length === 1 ? '' : 's')],
   [me.passkeys.length > 0, me.passkeys.length ? me.passkeys.length + ' passkey' + (me.passkeys.length === 1 ? '' : 's') : 'No passkeys'],
   [me.recovery_left > 2, me.recovery_left + ' recovery codes left']]);
  else status([[true, 'Two-factor by your sign-in provider']]);
  // Authenticator apps
  $('app-rows').replaceChildren(...me.apps.map((a, i) => {
   const tr = document.createElement('tr'); cell(tr, a.name + (i === 0 && me.apps.length > 1 ? ' (keeps the recovery codes)' : ''));
   cell(tr, when(a.created)); cell(tr, when(a.last_used)); const c = cell(tr, '');
   if (me.apps.length > 1) button(c, 'Remove', async () => {
    if (!confirm('Remove the authenticator app "' + a.name + '"? Its codes stop working.')) return;
    try { await api('account/app/remove', {id: a.id}); msg('Authenticator app removed.'); await refresh(); } catch (e) { msg(e.message); }
   }, 'secondary danger');
   return tr;
  }));
  $('app-add').hidden = me.apps.length >= me.max_apps || !$('app-setup').hidden;
  // Passkeys
  $('pk-max').textContent = me.max_passkeys; $('pk-pwless').hidden = !me.passwordless;
  $('pk-unsupported').hidden = !!window.PublicKeyCredential;
  const pkr = me.passkeys.map(k => {
   const tr = document.createElement('tr'); cell(tr, k.name); cell(tr, KINDS[k.kind] || KINDS.any);
   const np = cell(tr, !me.passwordless ? 'No: password first (directory account)' : k.discoverable === false ? 'No: add it again to sign in without the password' : k.discoverable ? 'Yes' : 'Usually: try it on the sign-in page');
   np.className = me.passwordless && k.discoverable ? 'ok' : me.passwordless && k.discoverable == null ? '' : 'off';
   cell(tr, when(k.created)); cell(tr, when(k.last_used));
   button(cell(tr, ''), 'Remove', async () => {
    if (!confirm('Remove "' + k.name + '"? You can still sign in with your authenticator app.')) return;
    try { await api('passkey/remove', {id: k.id}); msg('Passkey removed.'); await refresh(); } catch (e) { msg(e.message); }
   }, 'secondary danger');
   return tr;
  });
  if (!pkr.length) { const tr = document.createElement('tr'); const c = cell(tr, 'No passkeys or security keys yet.'); c.colSpan = 6; c.className = 'muted'; pkr.push(tr); }
  $('pk-rows').replaceChildren(...pkr);
  $('pk-add').hidden = me.passkeys.length >= me.max_passkeys || !window.PublicKeyCredential;
  // Recovery codes and sessions
  $('rec-left').textContent = me.recovery_left == null ? '' : me.recovery_left + ' of 10 left.';
  const others = Math.max(0, me.sessions - 1);
  $('ses-line').textContent = 'Signed in here since ' + when(me.signed_in) + '. ' +
   (others ? others + ' other session' + (others === 1 ? '' : 's') + ' (other browsers, phones or the HX RMM app).' : 'No other sessions.');
  $('ses-end').hidden = !others;
 }

 $('app-add').onsubmit = hold($('app-add'), async () => {
  const d = await api('account/app/begin', {code: $('app-code').value.trim()}); $('app-code').value = '';
  $('app-secret').textContent = d.secret.replace(/(.{4})/g, '$1 ').trim(); drawQR(d.uri);
  $('app-add').hidden = true; $('app-setup').hidden = false; $('app-new-code').value = ''; $('app-new-code').focus();
 });
 $('app-confirm').onsubmit = hold($('app-confirm'), async () => {
  try { await api('account/app/finish', {name: $('app-name').value.trim(), code: $('app-new-code').value.trim()}); }
  catch (e) { $('app-new-code').value = ''; if (/start again/i.test(e.message)) closeSetup(); throw e; }
  closeSetup(); $('app-name').value = ''; msg('Authenticator app added. Codes from any of your apps now sign you in.'); await refresh();
 });
 function closeSetup() { $('app-setup').hidden = true; $('app-secret').textContent = ''; $('qr').getContext('2d').clearRect(0, 0, 512, 512); refresh(); }
 $('app-cancel').onclick = () => { closeSetup(); msg(''); };

 for (const r of document.querySelectorAll('input[name=pk-kind]')) r.onchange = () => {
  const key = r.value === 'key' && r.checked;
  $('pk-name').placeholder = key ? 'YubiKey 5 NFC' : 'Work laptop';
  $('pk-hint').textContent = key ? 'Insert or tap your security key when the browser asks, then touch it or enter its PIN. To sign in without the password, the key needs a PIN.' : 'Your browser asks you to confirm with your fingerprint, face, PIN or phone.';
 };
 $('pk-add').onsubmit = hold($('pk-add'), async () => {
  const kind = document.querySelector('input[name=pk-kind]:checked').value;
  const o = await api('passkey/begin', {code: $('pk-code').value.trim(), kind}); $('pk-code').value = '';
  msg(kind === 'key' ? 'Insert or tap your security key…' : 'Follow your browser or device to create the passkey…');
  let cr;
  try { cr = await create(o.options); }
  catch (err) { throw Error(err.name === 'NotAllowedError' ? 'The passkey was cancelled or timed out.' : err.name === 'InvalidStateError' ? 'This passkey or security key is already registered for your account.' : err.message); }
  await api('passkey/finish', {name: $('pk-name').value.trim(), credential: cr.credential, discoverable: cr.discoverable}); $('pk-name').value = '';
  msg(me.passwordless && cr.discoverable !== false ? 'Added. Next time, press "Sign in with a passkey" on the sign-in page; no password needed.' : 'Added. Next time, choose "Use a passkey or security key" after your password.'); await refresh();
 });

 $('rec-new').onsubmit = hold($('rec-new'), async () => {
  if (!confirm('Make new recovery codes? The ones you have now stop working.')) return;
  const d = await api('account/recovery', {code: $('rec-code').value.trim()}); $('rec-code').value = '';
  $('rec-codes').replaceChildren(...d.recovery.map(c => { const li = document.createElement('li'); li.textContent = c; return li; }));
  $('rec-new').hidden = true; $('rec-show').hidden = false; await refresh();
 });
 $('rec-copy').onclick = async () => {
  try { await navigator.clipboard.writeText([...$('rec-codes').children].map(x => x.textContent).join('\n')); msg('Copied. Paste them into your password manager.'); }
  catch { msg('Copy is blocked here; write the codes down instead.'); }
 };
 $('rec-done').onclick = () => { $('rec-codes').replaceChildren(); $('rec-show').hidden = true; $('rec-new').hidden = false; msg(''); };

 $('pw-form').onsubmit = hold($('pw-form'), async () => {
  if ($('pw-new').value !== $('pw-again').value) throw Error('The two new passwords are not the same');
  const d = await api('account/password', {current: $('pw-current').value, password: $('pw-new').value});
  for (const i of ['pw-current', 'pw-new', 'pw-again']) $(i).value = '';
  msg('Password changed.' + (d.ended ? ' ' + d.ended + ' other session' + (d.ended === 1 ? '' : 's') + ' ended.' : '')); await refresh();
 });
 $('ses-end').onclick = async () => {
  try { const d = await api('account/sessions/end', {}); msg(d.ended + ' other session' + (d.ended === 1 ? '' : 's') + ' ended.'); await refresh(); } catch (e) { msg(e.message); }
 };
 $('lost-form').onsubmit = hold($('lost-form'), async () => {
  if (!confirm('Remove every authenticator app and passkey of your account and sign out? You set up a new authenticator app at the next sign-in.')) return;
  const code = $('lost-code').value.trim(); $('lost-code').value = '';
  await api('change', {action: 'reset2fa', username: me.user, code}); window.top.location.href = '/auth/';
 });
 refresh();
})();
