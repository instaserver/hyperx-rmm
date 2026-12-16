'use strict';
(() => {
  const $ = id => document.getElementById(id);
  const form = $('form');
  const data = () => Object.fromEntries(new FormData(form).entries());
  const post = (path, body) => fetch(path, {method: 'POST', headers: {'Content-Type': 'application/json'}, body: JSON.stringify(body), credentials: 'same-origin'});
  const showError = text => { $('error').textContent = text; $('error').hidden = !text; };

  fetch('/api/defaults', {credentials: 'same-origin'}).then(r => r.ok ? r.json() : {}).then(d => {
    for (const [k, v] of Object.entries(d)) {
      const el = form.elements[k];
      if (el && !el.value && v) el.value = v;
    }
  });

  form.addEventListener('submit', async ev => {
    ev.preventDefault();
    showError('');
    $('go').disabled = true;
    try {
      const check = await post('/api/check', data());
      if (!check.ok) { showError((await check.json()).error || 'Check the form'); return; }
      const res = await post('/api/apply', data());
      if (!res.ok) { showError((await res.json()).error || 'Setup could not start'); return; }
      form.hidden = true;
      $('progress').hidden = false;
      poll();
    } catch (e) {
      showError('The server did not answer. Is the setup service still running?');
    } finally {
      $('go').disabled = false;
    }
  });

  $('retry').addEventListener('click', () => { $('progress').hidden = true; $('retry').hidden = true; $('failed').hidden = true; form.hidden = false; });

  function render(v) {
    const ol = $('steps');
    ol.replaceChildren(...v.steps.map(s => {
      const li = document.createElement('li');
      li.className = s.state;
      li.textContent = s.title + (s.state === 'running' ? ' ...' : '');
      if (s.detail) { const p = document.createElement('div'); p.className = 'detail'; p.textContent = s.detail; li.append(p); }
      return li;
    }));
  }

  async function poll() {
    let v;
    try { v = await (await fetch('/api/status', {credentials: 'same-origin'})).json(); } catch (e) { setTimeout(poll, 2000); return; }
    render(v);
    if (v.state === 'running') { setTimeout(poll, 1500); return; }
    if (v.state === 'failed') { $('failed').hidden = false; $('retry').hidden = false; return; }
    if (v.state === 'done') {
      const r = v.result;
      $('ops-link').href = r.ops_url;
      $('npm-link').href = r.npm_url; $('npm-link').textContent = r.npm_url;
      $('npm-email').textContent = r.npm_email; $('npm-password').textContent = r.npm_password;
      $('done').hidden = false;
    }
  }

  $('finish').addEventListener('click', async () => {
    await post('/api/finish', {}).catch(() => null);
    $('finish').disabled = true;
    $('finish').textContent = 'Setup is closed';
  });
})();
