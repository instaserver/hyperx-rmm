/* HyperX RMM look 4.0: the theme switch in the header and under Settings -> Appearance. /auth/theme.js keeps the
 * choice (Dark, Light or System) and applies it to this page and to every console page in its frames. */
(() => {
 'use strict';
 const T = window.hxTheme, $ = id => document.getElementById(id);
 if (!T) return;
 const LABEL = {dark: 'Dark', light: 'Light', system: 'System'};
 function draw() {
  const c = T.get(), t = document.documentElement.dataset.theme;
  const b = $('hx-theme-toggle');
  if (b) { const next = t === 'light' ? 'dark' : 'light'; b.title = 'Theme: ' + LABEL[c] + (c === 'system' ? ' (' + LABEL[t] + ')' : '') + '. Switch to ' + LABEL[next] + '.'; b.setAttribute('aria-label', b.title); }
  for (const x of document.querySelectorAll('#hx-theme-choice button')) x.setAttribute('aria-pressed', String(x.dataset.theme === c));
 }
 function choose(v, msg) { T.set(v); draw(); const s = $('hx-settings-status'); if (msg && s) s.textContent = msg; }
 $('hx-theme-toggle')?.addEventListener('click', () => choose(document.documentElement.dataset.theme === 'light' ? 'dark' : 'light'));
 for (const x of document.querySelectorAll('#hx-theme-choice button')) x.addEventListener('click', () => choose(x.dataset.theme, 'Theme saved in this browser.'));
 // "Restore interface defaults" also brings the dark theme back.
 $('hx-reset')?.addEventListener('click', () => choose('dark'));
 window.addEventListener('hx-theme', draw);
 draw();
})();
