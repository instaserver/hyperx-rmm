'use strict';
/* HX RMM DIRECTORY 1.0.0: Active Directory and Entra ID setup wizards on the Users page. */
(() => {
  const $ = id => document.getElementById(id);
  if (!$('tab-ad')) return;
  let cfg = null, pin = '';

  async function call(path, d) {
    const r = await fetch('/auth/api/' + path, {cache: 'no-store', credentials: 'same-origin',
      ...(d ? {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(d)} : {})});
    if (r.status === 401) { window.top.location.href = '/auth/'; throw Error('Session expired'); }
    if (!r.ok) throw Error((await r.text()).slice(0, 400));
    return r.json();
  }
  const say = (id, text, ok) => { const e = $(id); e.textContent = text || ''; e.className = ok === true ? 'ok' : ok === false ? 'off' : ''; };
  async function busy(btn, fn) { btn.disabled = true; try { await fn(); } finally { btn.disabled = false; } }

  // Tabs: the three main tabs, and the GUI/CLI tabs inside each step.
  for (const b of document.querySelectorAll('nav.tabs [data-tab]')) b.onclick = () => {
    for (const x of document.querySelectorAll('nav.tabs [data-tab]')) { x.setAttribute('aria-selected', x === b); $(x.dataset.tab).hidden = x !== b; }
    if (['tab-ad', 'tab-entra', 'tab-oidc'].includes(b.dataset.tab) && !cfg) load();
  };
  for (const b of document.querySelectorAll('.tabs.mini [data-pane]')) b.onclick = () => {
    for (const x of b.parentNode.querySelectorAll('[data-pane]')) { x.setAttribute('aria-selected', x === b); $(x.dataset.pane).hidden = x !== b; }
  };
  for (const b of document.querySelectorAll('[data-copy]')) b.onclick = async () => {
    try { await navigator.clipboard.writeText($(b.dataset.copy).textContent); b.textContent = 'Copied'; setTimeout(() => { b.textContent = 'Copy'; }, 1500); }
    catch { b.textContent = 'Select and copy'; }
  };

  // Group mapping rows.
  function roleSelect(value) {
    const s = document.createElement('select');
    for (const [k, v] of Object.entries((cfg && cfg.roles) || {admin: 'Administrator', viewer: 'Read-only'})) s.add(new Option(v, k, false, k === value));
    return s;
  }
  function adRow(g = {}) {
    const row = document.createElement('div'); row.className = 'map';
    const name = Object.assign(document.createElement('input'), {placeholder: 'HyperX RMM Administrators', value: g.name || '', spellcheck: false});
    const dn = Object.assign(document.createElement('small'), {className: 'hint dn', textContent: g.dn || 'Not found yet: click Find'});
    row.dataset.dn = g.dn || '';
    const role = roleSelect(g.role || 'admin');
    const find = Object.assign(document.createElement('button'), {type: 'button', className: 'secondary small', textContent: 'Find'});
    const del = Object.assign(document.createElement('button'), {type: 'button', className: 'secondary small', textContent: 'Remove'});
    name.oninput = () => { row.dataset.dn = ''; dn.textContent = 'Not found yet: click Find'; };
    find.onclick = () => busy(find, async () => {
      try {
        const r = await call('directory', {action: 'ad_find_group', settings: adForm(), name: name.value});
        if (r.error) { dn.textContent = r.error; return; }
        if (!r.groups.length) { dn.textContent = 'No group with that name under the base DN'; return; }
        if (r.groups.length > 1) { dn.textContent = 'Several groups match; type the full DN: ' + r.groups.map(x => x.dn).join(' | '); return; }
        row.dataset.dn = r.groups[0].dn; name.value = r.groups[0].name; dn.textContent = r.groups[0].dn;
      } catch (e) { dn.textContent = e.message; }
    });
    del.onclick = () => row.remove();
    const left = document.createElement('div'); left.append(name, dn);
    row.append(left, role, find, del); $('ad-groups').append(row);
  }
  function enRow(g = {}) {
    const row = document.createElement('div'); row.className = 'map';
    const id = Object.assign(document.createElement('input'), {placeholder: 'Group object ID or app role value', value: g.id || '', spellcheck: false});
    const name = Object.assign(document.createElement('input'), {placeholder: 'Name, e.g. HyperX RMM Administrators', value: g.name || ''});
    const del = Object.assign(document.createElement('button'), {type: 'button', className: 'secondary small', textContent: 'Remove'});
    del.onclick = () => row.remove();
    row.append(id, name, roleSelect(g.role || 'admin'), del); $('en-groups').append(row);
  }

  // strict (saving): every typed group must be resolved; otherwise (test, find, check) unresolved rows are left out.
  function adForm(strict) {
    const groups = [...$('ad-groups').children].filter(r => r.querySelector('input').value.trim() && (strict || r.dataset.dn || r.querySelector('input').value.includes('=')))
      .map(r => ({dn: r.dataset.dn || (r.querySelector('input').value.includes('=') ? r.querySelector('input').value.trim() : ''), name: r.querySelector('input').value.trim(), role: r.querySelector('select').value}));
    return {servers: $('ad-servers').value, base_dn: $('ad-base').value, bind_user: $('ad-user').value, bind_password: $('ad-password').value,
            ca_pem: $('ad-ca').value, pin, groups};
  }
  function enForm() {
    return {tenant_id: $('en-tenant').value, client_id: $('en-client').value, client_secret: $('en-secret').value, secret_expires: $('en-expires').value,
            groups: [...$('en-groups').children].filter(r => r.querySelectorAll('input')[0].value.trim())
              .map(r => ({id: r.querySelectorAll('input')[0].value.trim(), name: r.querySelectorAll('input')[1].value.trim(), role: r.querySelector('select').value}))};
  }

  function show(d) {
    cfg = d;
    const ad = d.ad, en = d.entra;
    $('ad-state').textContent = ad.enabled ? 'On' : 'Off'; $('ad-state').className = 'pill' + (ad.enabled ? ' on' : '');
    $('en-state').textContent = en.enabled ? 'On' : 'Off'; $('en-state').className = 'pill' + (en.enabled ? ' on' : '');
    $('ad-servers').value = ad.servers.map(s => s.replace(/^ldaps:\/\//, '')).join(' ');
    $('ad-base').value = ad.base_dn; $('ad-user').value = ad.bind_user; $('ad-password').value = '';
    $('ad-password-hint').hidden = !ad.has_bind_password; pin = ad.pin || '';
    $('ad-ca').value = ''; $('ad-ca').placeholder = ad.ca ? 'Saved. Paste a new one to replace it.' : '-----BEGIN CERTIFICATE-----';
    $('ad-ca-info').textContent = ad.ca ? 'Saved CA: ' + ad.ca.subject + ' (expires ' + ad.ca.expires + ')' : pin ? 'Trusted certificate fingerprint: ' + pin : '';
    $('ad-groups').replaceChildren(); (ad.groups.length ? ad.groups : [{}]).forEach(adRow);
    $('en-tenant').value = en.tenant_id; $('en-client').value = en.client_id; $('en-secret').value = ''; $('en-expires').value = en.secret_expires || '';
    $('en-secret-hint').hidden = !en.has_client_secret;
    $('en-secret-warn').textContent = en.secret_warning || ''; $('en-secret-warn').hidden = !en.secret_warning;
    $('en-groups').replaceChildren(); (en.groups.length ? en.groups : [{}]).forEach(enRow);
    for (const e of document.querySelectorAll('.redirect')) e.textContent = en.redirect_uri;
    $('en1-code').textContent = [
      'az login',
      'APP=$(az ad app create --display-name "HyperX RMM" --sign-in-audience AzureADMyOrg \\',
      '  --web-redirect-uris "' + en.redirect_uri + '" --query appId -o tsv)',
      'az ad sp create --id "$APP" >/dev/null',
      'echo "Application (client) ID: $APP"',
      'echo "Directory (tenant) ID:   $(az account show --query tenantId -o tsv)"'].join('\n');
  }
  async function load() { try { show(await call('directory')); } catch (e) { say('message', e.message, false); } }

  function certInfo(c) {
    const dl = $('ad-cert'); dl.replaceChildren();
    for (const [k, v] of [['Subject', c.subject], ['Issued by', c.issuer], ['Expires', c.expires], ['SHA-256', c.sha256]]) {
      dl.append(Object.assign(document.createElement('dt'), {textContent: k}), Object.assign(document.createElement('dd'), {textContent: v}));
    }
  }
  async function adTest(btn) {
    await busy(btn, async () => {
      say('ad-test-result', 'Testing…'); $('ad-trust').hidden = true;
      try {
        const r = await call('directory', {action: 'ad_test', settings: adForm()});
        if (r.ok) say('ad-test-result', 'Connected to ' + r.server + ' and signed in as the service account.', true);
        else {
          say('ad-test-result', r.error, false);
          if (r.untrusted) { certInfo(r.untrusted); $('ad-trust').hidden = false; $('ad-trust').dataset.sha = r.untrusted.sha256; }
        }
      } catch (e) { say('ad-test-result', e.message, false); }
    });
  }
  $('ad-test').onclick = e => adTest(e.target);
  $('ad-trust-btn').onclick = e => { pin = $('ad-trust').dataset.sha; $('ad-ca-info').textContent = 'Trusted certificate fingerprint: ' + pin + ' (saved with the settings)'; adTest(e.target); };
  $('ad-add').onclick = () => adRow();
  $('en-add').onclick = () => enRow();
  $('ad-check').onclick = e => busy(e.target, async () => {
    say('ad-check-result', 'Checking…');
    try {
      const r = await call('directory', {action: 'ad_check_user', settings: adForm(), username: $('ad-check-name').value});
      if (r.error) say('ad-check-result', r.error, false);
      else if (!r.found) say('ad-check-result', 'No enabled user with that name under the base DN.', false);
      else if (r.disabled) say('ad-check-result', r.display + ' (' + r.name + ') is disabled in Active Directory.', false);
      else if (!r.role) say('ad-check-result', r.display + ' (' + r.name + ') is in no mapped group, so cannot sign in.', false);
      else say('ad-check-result', r.display + ' (' + r.name + ') signs in as ' + cfg.roles[r.role] + ', from: ' + r.groups.join(', ') + '.', true);
    } catch (e) { say('ad-check-result', e.message, false); }
  });

  async function save(kind, action, enabled, btn) {
    const out = kind + '-save-result';
    await busy(btn, async () => {
      say(out, 'Saving…');
      try {
        const r = await call('directory', {action, enabled, settings: kind === 'ad' ? adForm(true) : enForm()});
        if (!r.saved) { say(out, 'Not saved: ' + (r.error || 'the connection test failed'), false); return; }
        show(r.directory);
        say(out, enabled ? 'Saved and turned on.' : action.endsWith('_off') ? 'Turned off. Directory accounts can no longer sign in; local accounts still can.' : 'Saved. Sign-in stays off.', true);
      } catch (e) { say(out, e.message, false); }
    });
  }
  $('ad-save-on').onclick = e => save('ad', 'ad_save', true, e.target);
  $('ad-save').onclick = e => save('ad', 'ad_save', false, e.target);
  $('ad-off').onclick = e => save('ad', 'ad_off', false, e.target);
  $('en-save-on').onclick = e => save('en', 'entra_save', true, e.target);
  $('en-save').onclick = e => save('en', 'entra_save', false, e.target);
  $('en-off').onclick = e => save('en', 'entra_off', false, e.target);
  $('en-test').onclick = e => busy(e.target, async () => {
    say('en-test-result', 'Testing…');
    try {
      const r = await call('directory', {action: 'entra_test', settings: enForm()});
      say('en-test-result', r.ok ? 'Microsoft accepted the tenant, application ID and secret.' : r.error, r.ok);
    } catch (e) { say('en-test-result', e.message, false); }
  });
})();
