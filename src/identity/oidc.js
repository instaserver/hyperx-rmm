'use strict';
/* HX RMM OIDC 1.0.0: generic OpenID Connect wizard on the Users page (authentik, Keycloak, Okta, Entra ID, others). */
(() => {
  const $ = id => document.getElementById(id);
  if (!$('tab-oidc')) return;
  let cfg = null;
  // Per provider: issuer example, scopes, group claim and button name the wizard fills in when the field is empty.
  const PRESET = {
    authentik: {issuer: 'https://authentik.example.com/application/o/hyperx-rmm/', scopes: 'openid profile email', claim: 'groups', label: 'authentik',
      group: 'HyperX RMM Administrators'},
    keycloak: {issuer: 'https://keycloak.example.com/realms/example', scopes: 'openid profile email', claim: 'groups', label: 'Keycloak',
      group: 'HyperX RMM Administrators'},
    okta: {issuer: 'https://example.okta.com', scopes: 'openid profile email groups', claim: 'groups', label: 'Okta', group: 'HyperX RMM Administrators'},
    entra: {issuer: 'https://login.microsoftonline.com/00000000-0000-0000-0000-000000000000/v2.0', scopes: 'openid profile email', claim: 'groups',
      label: 'Microsoft', group: 'Group object ID, such as 00000000-0000-0000-0000-000000000000'},
    other: {issuer: 'https://sso.example.com', scopes: 'openid profile email', claim: 'groups', label: '', group: 'Group name or ID'},
  };

  async function call(path, d) {
    const r = await fetch('/auth/api/' + path, {cache: 'no-store', credentials: 'same-origin',
      ...(d ? {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(d)} : {})});
    if (r.status === 401) { window.top.location.href = '/auth/'; throw Error('Session expired'); }
    if (!r.ok) throw Error((await r.text()).slice(0, 400));
    return r.json();
  }
  const say = (id, text, ok) => { const e = $(id); e.textContent = text || ''; e.className = ok === true ? 'ok' : ok === false ? 'off' : ''; };
  async function busy(btn, fn) { btn.disabled = true; try { await fn(); } finally { btn.disabled = false; } }
  const provider = () => (document.querySelector('input[name=oc-provider]:checked') || {}).value || 'other';

  function roleSelect(value) {
    const s = document.createElement('select');
    for (const [k, v] of Object.entries((cfg && cfg.roles) || {admin: 'Administrator', viewer: 'Read-only'})) s.add(new Option(v, k, false, k === value));
    s.onchange = cli;
    return s;
  }
  function row(g = {}) {
    const r = document.createElement('div'); r.className = 'map';
    const value = Object.assign(document.createElement('input'), {placeholder: PRESET[provider()].group, value: g.value || '', spellcheck: false});
    const name = Object.assign(document.createElement('input'), {placeholder: 'Name you will recognise (optional)', value: g.name && g.name !== g.value ? g.name : ''});
    const del = Object.assign(document.createElement('button'), {type: 'button', className: 'secondary small', textContent: 'Remove'});
    value.oninput = cli;
    del.onclick = () => { r.remove(); cli(); };
    r.append(value, name, roleSelect(g.role || 'admin'), del); $('oc-groups').append(r);
  }
  function groups() {
    return [...$('oc-groups').children].filter(r => r.querySelectorAll('input')[0].value.trim()).map(r => {
      const [v, n] = r.querySelectorAll('input');
      return {value: v.value.trim(), name: n.value.trim() || v.value.trim(), role: r.querySelector('select').value};
    });
  }
  function form() {
    return {provider: provider(), issuer: $('oc-issuer').value.trim(), client_id: $('oc-client').value.trim(), client_secret: $('oc-secret').value,
      label: $('oc-label').value.trim(), scopes: $('oc-scopes').value.trim(), group_claim: $('oc-claim').value.trim(),
      username_claim: $('oc-user').value.trim(), ca_pem: $('oc-ca').value.trim(), require_mfa: $('oc-mfa').checked, groups: groups()};
  }

  // Shell quoting for the CLI tab: single quotes, with ' written as '\''.
  const q = s => "'" + String(s).replace(/'/g, "'\\''") + "'";
  function cli() {
    const f = form(), p = PRESET[f.provider];
    const lines = ['python3 /opt/hyperx-rmm/identity/hxoidc.py set --provider ' + f.provider + ' \\',
      '  --issuer ' + q(f.issuer || p.issuer) + ' \\', '  --client-id ' + q(f.client_id || 'CLIENT-ID') + ' \\'];
    if (f.label) lines.push('  --label ' + q(f.label) + ' \\');
    lines.push('  --scopes ' + q(f.scopes || p.scopes) + ' --group-claim ' + q(f.group_claim || p.claim) + ' \\');
    if (f.username_claim && f.username_claim !== 'preferred_username') lines.push('  --username-claim ' + q(f.username_claim) + ' \\');
    if (f.ca_pem || (cfg && cfg.ca)) lines.push('  --ca-file /root/provider-ca.pem \\');
    lines.push('  --require-mfa ' + (f.require_mfa ? 'yes' : 'no') + ' \\');
    for (const g of (f.groups.length ? f.groups : [{value: 'HyperX RMM Administrators', role: 'admin'}, {value: 'HyperX RMM Read-only', role: 'viewer'}]))
      lines.push('  --map ' + q(g.value + '=' + g.role) + ' \\');
    lines.push('  --enable');
    $('oc4-code').textContent = lines.join('\n');
  }

  function showProvider(keepFields) {
    const p = provider(), pre = PRESET[p];
    for (const e of document.querySelectorAll('#tab-oidc [data-prov]')) e.hidden = e.dataset.prov !== p;
    $('oc-issuer').placeholder = pre.issuer; $('oc-label').placeholder = pre.label || 'Company SSO';
    $('oc-scopes').placeholder = pre.scopes; $('oc-claim').placeholder = pre.claim;
    if (!keepFields) { $('oc-scopes').value = pre.scopes; $('oc-claim').value = pre.claim; if (!$('oc-label').value) $('oc-label').value = pre.label; }
    for (const i of $('oc-groups').querySelectorAll('.map input:first-child')) i.placeholder = pre.group;
    preview(); cli();
  }
  function preview() {
    const p = provider();
    $('oc-button-preview').textContent = 'Sign in with ' + ($('oc-label').value.trim() || (p !== 'other' && cfg ? cfg.providers[p] : 'single sign-on'));
  }

  function show(d) {
    cfg = d;
    $('oc-state').textContent = d.enabled ? 'On' : 'Off'; $('oc-state').className = 'pill' + (d.enabled ? ' on' : '');
    for (const r of document.querySelectorAll('input[name=oc-provider]')) r.checked = r.value === d.provider;
    $('oc-issuer').value = d.issuer; $('oc-client').value = d.client_id; $('oc-secret').value = ''; $('oc-label').value = d.label;
    $('oc-scopes').value = d.scopes; $('oc-claim').value = d.group_claim; $('oc-user').value = d.username_claim; $('oc-mfa').checked = d.require_mfa;
    $('oc-secret-hint').hidden = !d.has_client_secret;
    $('oc-ca').value = ''; $('oc-ca').placeholder = d.ca ? 'Saved. Paste a new one to replace it.' : '-----BEGIN CERTIFICATE-----';
    $('oc-ca-info').textContent = d.ca ? 'Saved CA certificate, SHA-256 ' + d.ca.sha256 : 'Leave empty for a publicly trusted certificate.';
    for (const e of document.querySelectorAll('.oidc-redirect')) e.textContent = d.redirect_uri;
    $('oc-groups').replaceChildren(); (d.groups.length ? d.groups : [{}]).forEach(row);
    showProvider(true);
  }
  async function load() { try { show((await call('directory')).oidc); } catch (e) { say('oc-save-result', e.message, false); } }

  for (const b of document.querySelectorAll('nav.tabs [data-tab="tab-oidc"]')) b.addEventListener('click', () => { if (!cfg) load(); });
  for (const r of document.querySelectorAll('input[name=oc-provider]')) r.onchange = () => showProvider(false);
  for (const id of ['oc-issuer', 'oc-client', 'oc-label', 'oc-scopes', 'oc-claim', 'oc-user', 'oc-ca', 'oc-mfa']) $(id).addEventListener('input', () => { preview(); cli(); });
  $('oc-add').onclick = () => { row(); cli(); };

  $('oc-test').onclick = e => busy(e.target, async () => {
    say('oc-test-result', 'Testing…');
    try {
      const r = await call('directory', {action: 'oidc_test', settings: form()});
      say('oc-test-result', r.ok ? 'Connected to ' + r.issuer + '. The provider accepted the client ID and secret.' + (r.notes && r.notes.length ? ' ' + r.notes.join(' ') : '') : r.error, r.ok);
    } catch (err) { say('oc-test-result', err.message, false); }
  });
  async function save(action, enabled, btn) {
    await busy(btn, async () => {
      say('oc-save-result', 'Saving…');
      try {
        const r = await call('directory', {action, enabled, settings: form()});
        if (!r.saved) { say('oc-save-result', 'Not saved: ' + (r.error || 'the connection test failed'), false); return; }
        show(r.oidc);
        say('oc-save-result', action === 'oidc_off' ? 'Turned off. People can no longer sign in with the provider; local accounts still can.'
          : enabled ? 'Saved and turned on. The sign-in page now shows "' + r.oidc.button + '".' : 'Saved. Sign-in stays off.', true);
      } catch (err) { say('oc-save-result', err.message, false); }
    });
  }
  $('oc-save-on').onclick = e => save('oidc_save', true, e.target);
  $('oc-save').onclick = e => save('oidc_save', false, e.target);
  $('oc-off').onclick = e => save('oidc_off', false, e.target);
  showProvider(true);
})();
