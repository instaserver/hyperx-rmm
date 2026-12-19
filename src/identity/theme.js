/* HyperX RMM theme 1.0.0
 * Loaded, without defer, in the <head> of every console page (<script src="/auth/theme.js">), before the first paint.
 * Sets <html data-theme="dark|light"> from the choice kept in this browser: Dark (the default), Light, or System (the
 * operating system's setting, followed live). The light rules come from tools/build_theme.py.
 * Pages in frames share the choice: a change in one page reaches every open page and frame at once.
 * window.hxTheme.get() gives the choice, .set('dark'|'light'|'system') changes it; the hx-theme event follows. */
(() => {
 'use strict';
 const KEY = 'hyperx-theme', html = document.documentElement, CHOICES = ['dark', 'light', 'system'];
 const mq = window.matchMedia ? window.matchMedia('(prefers-color-scheme: light)') : null;
 function choice() {
  let v = null;
  try { v = localStorage.getItem(KEY); } catch (e) { /* storage blocked: stay on the default */ }
  return CHOICES.includes(v) ? v : 'dark';
 }
 function apply() {
  const c = choice(), t = c === 'system' ? (mq && mq.matches ? 'light' : 'dark') : c;
  if (html.dataset.theme !== t || html.dataset.themeChoice !== c) {
   html.dataset.theme = t; html.dataset.themeChoice = c; html.style.colorScheme = t;
   for (const m of document.querySelectorAll('meta[name="theme-color"]')) m.content = t === 'light' ? '#f4f7fa' : '#07131f';
   window.dispatchEvent(new CustomEvent('hx-theme', {detail: {theme: t, choice: c}}));
  }
 }
 window.hxTheme = {
  get: choice,
  set(v) {
   if (!CHOICES.includes(v)) return;
   try { localStorage.setItem(KEY, v); } catch (e) { /* not kept, still shown */ }
   apply();
   // Frames of the same console do not get a storage event from their own window: tell them directly.
   for (const f of document.querySelectorAll('iframe')) { try { f.contentWindow.hxTheme && f.contentWindow.hxTheme.refresh(); } catch (e) { /* other origin */ } }
  },
  refresh: apply
 };
 apply();
 window.addEventListener('storage', e => { if (e.key === KEY) apply(); });
 if (mq) (mq.addEventListener ? mq.addEventListener('change', apply) : mq.addListener(apply));
 document.addEventListener('DOMContentLoaded', () => { for (const m of document.querySelectorAll('meta[name="theme-color"]')) m.content = html.dataset.theme === 'light' ? '#f4f7fa' : '#07131f'; });
})();
