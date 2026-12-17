/* HyperX RMM Read-only view 1.0.0
 * Loaded by every console page (<script src="/auth/readonly.js" data-app="NAME">). For a Read-only user it marks
 * <html> with the class hx-readonly; readonly.css then hides the controls that change something, and the form
 * fields listed in LOCK below become view-only. The servers refuse every change from a Read-only session anyway:
 * this only keeps people from clicking buttons that cannot work.
 * Mark a control with data-hx-change to hide it from Read-only users, or with data-hx-ro to show it only to them.
 * The page can ask window.hxReadOnly() and listen for the hx-role event (detail.readOnly) after the role is known. */
(() => {
 'use strict';
 const html = document.documentElement, K = 'hx-readonly', me = document.currentScript;
 const app = (me && me.dataset.app) || '';
 if (app) html.dataset.hxApp = app;
 try { if (window.top === window) html.classList.add('hx-top'); } catch (e) { /* cross-origin parent */ }
 // Form fields that stay visible (people may read them) but cannot be edited.
 const LOCK = {
  ops: '#hx-net-admin,#hx-net-agents,#hx-notify input,#hx-notify select,#hx-notify textarea,#hx-bk-settings input',
  maintenance: '#settings input,#settings select,#settings textarea,#node-pick input,#force',
  patches: 'form.ring input,form.ring select,form.ring textarea,#catalog-table select,#catalog-table input,#app-form input',
  scripts: '#s-form input,#s-form select,#s-form textarea,#g-form input:not([type=search]),#g-form select',
  updates: '#gh input'
 }[app];
 let ro = false, cached = null, queued = false;
 try { cached = sessionStorage.getItem(K); } catch (e) { /* storage blocked */ }
 const css = document.createElement('link');
 css.rel = 'stylesheet';
 css.href = '/auth/readonly.css?v=1.0.0';
 (document.head || html).appendChild(css);

 function lock() {
  queued = false;
  if (!ro || !LOCK) return;
  for (const e of document.querySelectorAll(LOCK)) {
   if (e.matches('select,input[type=checkbox],input[type=radio],input[type=file]')) e.disabled = true;
   else e.readOnly = true;
  }
 }
 function relock() {
  if (!ro || !LOCK || queued) return;
  queued = true;
  requestAnimationFrame(lock);
 }
 function set(v, announce) {
  ro = v;
  window.HX_READONLY = v;
  html.classList.toggle(K, v);
  try { sessionStorage.setItem(K, v ? '1' : '0'); } catch (e) { /* storage blocked */ }
  if (document.body) relock();
  if (announce) window.dispatchEvent(new CustomEvent('hx-role', {detail: {readOnly: v}}));
 }
 window.hxReadOnly = () => ro;
 // Paint the last known role at once (no flash of buttons), then confirm it with the identity service.
 if (cached === '1') set(true, false);
 new MutationObserver(relock).observe(html, {childList: true, subtree: true});
 document.addEventListener('DOMContentLoaded', relock);
 let first = true;
 async function check() {
  try {
   const r = await fetch('/auth/api/me', {cache: 'no-store', credentials: 'same-origin'});
   if (!r.ok) return;
   const d = await r.json();
   const v = d.read_only === true, changed = v !== ro;
   if (changed || first) set(v, changed);
  } catch (e) { /* identity unavailable: keep the last known role; the servers still decide */ } finally { first = false; }
 }
 check();
 // A role changed by an administrator applies to new sign-ins; re-check now and then for long-open consoles.
 setInterval(check, 60000);
})();
