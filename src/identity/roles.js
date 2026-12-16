'use strict';
/* HX RMM ROLES 1.0.0: custom roles (Administrators edit) and four-eyes approvals (anyone with the permission decides). */
(() => {
  const $ = id => document.getElementById(id);
  if (!$('tab-roles')) return;
  let data = null, editing = null;

  async function call(path, d) {
    const r = await fetch('/auth/api/' + path, {cache: 'no-store', credentials: 'same-origin',
      ...(d ? {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(d)} : {})});
    if (r.status === 401) { window.top.location.href = '/auth/'; throw Error('Session expired'); }
    if (!r.ok) throw Error((await r.text()).slice(0, 400));
    return r.json();
  }
  const say = t => { $('message').textContent = t || ''; };
  const el = (tag, props = {}, ...kids) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids); return e; };
  const td = (...kids) => el('td', {}, ...kids);
  const chips = (items, cls = '') => el('div', {className: 'chips'}, ...items.map(t => el('span', {className: 'chip ' + cls, textContent: t})));
  const label = k => ((data && data.permissions.find(p => p.key === k)) || {label: k}).label;
  const when = t => new Date(t * 1000).toLocaleString();

  // ---- Roles ---------------------------------------------------------------------------------------------------
  async function loadRoles() {
    try { data = await call('roles'); } catch (e) { say(e.message); return; }
    const rows = $('role-rows'); rows.replaceChildren();
    const groupName = id => ((data.groups || []).find(g => g.id === id) || {name: 'Deleted group #' + id}).name;
    const clientName = id => ((data.clients || []).find(c => c.id === id) || {name: 'Deleted client #' + id}).name;
    for (const r of data.roles) {
      const act = td();
      if (data.can_edit && !r.builtin) act.append(el('button', {type: 'button', className: 'small', textContent: 'Edit', onclick: () => edit(r)}));
      const name = td(el('b', {textContent: r.name}));
      if (r.description) name.append(el('small', {className: 'sub', textContent: r.description}));
      rows.append(el('tr', {},
        name,
        td(r.id === 'admin' ? 'All, plus users, roles and sign-in' : r.permissions.length ? chips(r.permissions.map(label)) : 'None (view only)'),
        td(r.groups ? chips(r.groups.map(groupName)) : 'All devices', r.clients ? chips(r.clients.map(clientName), 'client') : ''),
        td(r.approval.length ? chips(r.approval.map(label), 'warn') : 'Off'),
        td(r.users.length ? r.users.join(', ') : '-'),
        act));
    }
    for (const x of document.querySelectorAll('#tab-roles [data-admin]')) x.hidden = !data.can_edit;
    $('admin-approval-panel').hidden = !data.can_edit;
    const admin = data.roles.find(r => r.id === 'admin');
    $('admin-approval').replaceChildren(...data.permissions.filter(p => p.approvable).map(p =>
      el('label', {className: 'check'}, el('input', {type: 'checkbox', value: p.key, checked: admin.approval.includes(p.key)}), p.label)));
  }

  function checkbox(name, p, on) {
    return el('label', {className: 'check'}, el('input', {type: 'checkbox', name, value: p.key, checked: on}),
      el('span', {}, p.label + (p.kind === 'server' ? ' (server-wide)' : ''), el('small', {textContent: p.description})));
  }
  function syncForm() {
    const limited = document.querySelector('input[name=role-clients]:checked').value === 'some';
    const scoped = document.querySelector('input[name=role-scope]:checked').value === 'groups' || limited;
    for (const c of document.querySelectorAll('#role-client-list input')) c.disabled = !limited;
    $('role-clients-hint').textContent = limited ? 'Pages that show the whole server (Proxmox, Settings, integrations) are hidden from this role, and it holds device permissions only.' : '';
    for (const c of document.querySelectorAll('#role-perms input')) {
      const p = data.permissions.find(x => x.key === c.value);
      c.disabled = scoped && p.kind === 'server'; if (c.disabled) c.checked = false;
    }
    for (const c of document.querySelectorAll('#role-groups input')) c.disabled = document.querySelector('input[name=role-scope]:checked').value !== 'groups';
    const held = new Set([...document.querySelectorAll('#role-perms input:checked')].map(c => c.value));
    for (const c of document.querySelectorAll('#role-approval input')) { c.disabled = !held.has(c.value); if (c.disabled) c.checked = false; }
    $('role-groups-hint').textContent = scoped && !limited ? 'Server-wide permissions are not available to a role limited to device groups.' : '';
  }
  function edit(r) {
    editing = r ? r.id : null;
    $('role-title').textContent = r ? 'Edit role: ' + r.name : 'New role';
    $('role-name').value = r ? r.name : ''; $('role-desc').value = r ? r.description || '' : '';
    $('role-perms').replaceChildren(el('legend', {textContent: 'Permissions'}), ...data.permissions.map(p => checkbox('perm', p, !!r && r.permissions.includes(p.key))));
    $('role-approval').replaceChildren(el('legend', {textContent: 'Four-eyes approval: these actions wait for a second person'}),
      ...data.permissions.filter(p => p.approvable).map(p => checkbox('appr', p, !!r && r.approval.includes(p.key))));
    const groups = data.groups || [];
    $('role-groups').replaceChildren(...(groups.length ? groups.map(g => el('label', {className: 'check'},
      el('input', {type: 'checkbox', value: String(g.id), checked: !!(r && r.groups && r.groups.includes(g.id))}), g.name + ' (' + g.count + ')'))
      : [el('span', {className: 'muted small', textContent: data.groups ? 'No device groups yet: create them on Devices > Groups.' : 'Device groups cannot be read right now.'})]));
    for (const x of document.querySelectorAll('input[name=role-scope]')) x.checked = x.value === (r && r.groups ? 'groups' : 'all');
    const clients = data.clients || [];
    $('role-client-list').replaceChildren(...(clients.length ? clients.map(c => el('label', {className: 'check'},
      el('input', {type: 'checkbox', value: String(c.id), checked: !!(r && r.clients && r.clients.includes(c.id))}), c.name + ' (' + c.count + ')'))
      : [el('span', {className: 'muted small', textContent: 'Clients cannot be read right now.'})]));
    for (const x of document.querySelectorAll('input[name=role-clients]')) x.checked = x.value === (r && r.clients ? 'some' : 'all');
    $('role-delete').hidden = !r;
    $('role-edit').hidden = false; syncForm(); $('role-name').focus();
  }
  $('role-form').onchange = syncForm;
  $('role-new').onclick = () => edit(null);
  $('role-cancel').onclick = () => { $('role-edit').hidden = true; };
  $('role-form').onsubmit = async e => {
    e.preventDefault();
    const scoped = document.querySelector('input[name=role-scope]:checked').value === 'groups';   // device groups only
    const role = {name: $('role-name').value, description: $('role-desc').value,
      permissions: [...document.querySelectorAll('#role-perms input:checked')].map(c => c.value),
      approval: [...document.querySelectorAll('#role-approval input:checked')].map(c => c.value),
      groups: scoped ? [...document.querySelectorAll('#role-groups input:checked')].map(c => Number(c.value)) : 'all',
      clients: document.querySelector('input[name=role-clients]:checked').value === 'some'
        ? [...document.querySelectorAll('#role-client-list input:checked')].map(c => Number(c.value)) : 'all'};
    try { await call('roles', {action: 'save', id: editing, role}); $('role-edit').hidden = true; say('Role saved.'); await loadRoles(); }
    catch (err) { say(err.message); }
  };
  $('role-delete').onclick = async () => {
    if (!editing || !confirm('Delete this role?')) return;
    try { await call('roles', {action: 'delete', id: editing}); $('role-edit').hidden = true; say('Role deleted.'); await loadRoles(); }
    catch (err) { say(err.message); }
  };
  $('admin-approval-save').onclick = async () => {
    try {
      await call('roles', {action: 'admin_approval', approval: [...document.querySelectorAll('#admin-approval input:checked')].map(c => c.value)});
      say('Saved.'); await loadRoles();
    } catch (err) { say(err.message); }
  };

  // ---- Approvals -----------------------------------------------------------------------------------------------
  const STATES = {pending: 'Waiting', approved: 'Approved, not run yet', declined: 'Declined', used: 'Approved and run', expired: 'Expired', withdrawn: 'Withdrawn'};
  function details(r) {
    const parts = Object.entries(r.detail || {}).filter(([k]) => k !== 'confirm').map(([k, v]) => k + ': ' + (Array.isArray(v) ? v.join(', ') : typeof v === 'object' && v ? JSON.stringify(v) : String(v)));
    return el('small', {className: 'sub', textContent: parts.join(' · ').slice(0, 400)});
  }
  async function decide(r, decision) {
    const note = decision === 'decline' ? prompt('Why? (optional, shown to ' + r.requester + ')') : '';
    if (note === null) return;
    try { await call('approvals', {id: r.id, decision, note}); say('Request #' + r.id + ': ' + (decision === 'approve' ? 'approved. ' + r.requester + ' can run it now.' : decision + 'd.')); await loadApprovals(); }
    catch (err) { say(err.message); }
  }
  async function loadApprovals() {
    let d; try { d = await call('approvals'); } catch (e) { say(e.message); return; }
    const pend = d.requests.filter(r => r.state === 'pending'), done = d.requests.filter(r => r.state !== 'pending').slice(0, 50);
    $('appr-pending').replaceChildren(...pend.map(r => {
      const act = td();
      if (r.can_decide) {
        act.append(el('button', {type: 'button', className: 'small', textContent: 'Approve', onclick: () => decide(r, 'approve')}),
                   el('button', {type: 'button', className: 'small secondary danger', textContent: 'Decline', onclick: () => decide(r, 'decline')}));
      } else if (r.requester === d.user) {
        act.append(el('button', {type: 'button', className: 'small secondary', textContent: 'Withdraw', onclick: () => decide(r, 'withdraw')}));
      } else act.append(el('span', {className: 'muted small', textContent: 'Your role cannot approve this'}));
      return el('tr', {}, td('#' + r.id), td(when(r.created)), td(r.requester, el('small', {className: 'sub', textContent: r.client})), td(r.summary), td(details(r)), act);
    }));
    $('appr-none').hidden = pend.length > 0;
    const mine = pend.filter(r => r.can_decide).length;
    $('appr-count').hidden = !mine; $('appr-count').textContent = mine;
    $('appr-done').replaceChildren(...done.map(r => el('tr', {}, td('#' + r.id), td(when(r.created)), td(r.requester), td(r.summary),
      td(STATES[r.state] || r.state, r.note ? el('small', {className: 'sub', textContent: r.note}) : ''), td(r.decided_by || '-'))));
  }

  for (const b of document.querySelectorAll('nav.tabs [data-tab]')) b.addEventListener('click', () => {
    if (b.dataset.tab === 'tab-roles') loadRoles();
    if (b.dataset.tab === 'tab-approvals') loadApprovals();
  });
  loadApprovals();
  if (location.hash === '#approvals') document.querySelector('[data-tab=tab-approvals]').click();
  if ($('refresh')) $('refresh').addEventListener('click', () => { if (!$('tab-roles').hidden) loadRoles(); loadApprovals(); });
})();
