/* HX ENDPOINT SECURITY 1.0.0: antivirus actions and disk encryption recovery keys.
 *  - Device page, Security tab: the "Antivirus & encryption" card (#hd-endsec). Live state from the device (Microsoft
 *    Defender, other registered antivirus, ClamAV or Defender for Endpoint; BitLocker or LUKS volumes), actions, and the
 *    recovery keys stored for the device.
 *  - Protection > Recovery keys (#recovery-keys): every stored key and which BitLocker devices have none.
 * Data and changes go through the Remote broker (/updates/remote/security/api/), which checks the role (Antivirus and
 * encryption to look, Antivirus and encryption actions to act, Show recovery keys to reveal one) and writes every
 * request to the audit log. A key is shown only on request, as text, and hidden again after a minute. */
(() => {
'use strict';
const API = '/updates/remote/security/api/';
const $ = id => document.getElementById(id);
function h(tag, attrs, ...kids) {
 const e = document.createElement(tag);
 for (const [k, v] of Object.entries(attrs || {})) {
  if (v === undefined || v === null || v === false) continue;
  if (k === 'text') e.textContent = v;
  else if (k === 'class') e.className = v;
  else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
  else if (k === 'value') e.value = v;
  else e.setAttribute(k, v === true ? '' : v);
 }
 for (const k of kids.flat()) if (k !== null && k !== undefined && k !== false) e.append(k instanceof Node ? k : document.createTextNode(String(k)));
 return e;
}
const when = t => Number.isFinite(t) && t > 0 ? new Date(t * 1000).toLocaleString(undefined, {year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit'}) : '—';
const ago = t => { if (!Number.isFinite(t) || t <= 0) return '—'; const s = Math.max(0, Date.now() / 1000 - t); return s < 90 ? 'just now' : s < 5400 ? Math.round(s / 60) + ' min ago' : s < 172800 ? Math.round(s / 3600) + ' h ago' : Math.round(s / 86400) + ' days ago'; };
const ro = () => typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true;
const DEVICE = /^#device\/([A-Za-z0-9][A-Za-z0-9-]{0,63})\//;
const deviceName = () => { const m = DEVICE.exec(location.hash); return m ? m[1].toUpperCase() : null; };
const securityOpen = () => { const p = document.querySelector('#device [data-hd-panel="security"]'); return p && !p.hidden; };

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
const yes = (v, good, bad) => v === true ? pill('ok', good || 'On') : v === false ? pill('bad', bad || 'Off') : pill('muted', 'Unknown');
const stat = (label, value) => h('div', {class: 'hdx-stat'}, h('span', {text: label}), value instanceof Node ? value : h('b', {text: value ?? '—'}));
function table(heads, rows, empty) {
 if (!rows.length) return h('p', {class: 'hd-empty muted', text: empty || 'Nothing to show.'});
 return h('div', {class: 'hd-table-wrap'}, h('table', {class: 'hd-table'}, h('thead', {}, h('tr', {}, heads.map(x => h('th', {scope: 'col', text: x})))),
  h('tbody', {}, rows.map(r => h('tr', {}, r.map(v => h('td', {}, v instanceof Node ? v : (v === null || v === undefined || v === '' ? '—' : String(v)))))))));
}
const sigAge = t => { if (!Number.isFinite(t) || t <= 0) return pill('muted', 'Unknown'); const d = (Date.now() / 1000 - t) / 86400; return pill(d <= 3 ? 'ok' : d <= 7 ? 'warn' : 'bad', d < 1 ? 'Today' : Math.floor(d) + ' days old'); };
const KIND = {bitlocker: 'BitLocker', filevault: 'FileVault', luks: 'LUKS', other: 'Other'};

// ----------------------------------------------------------------------------------------------------- device card
let S = null, L = null, host = null, busy = false, msg = '', bad = false, shown = null, seq = 0, lastErr = '';
function say(text, isBad) { msg = text || ''; bad = !!isBad; const m = $('es-msg'); if (m) { m.textContent = msg; m.className = 'es-msg' + (bad ? ' es-bad' : ''); } }
async function loadState() {
 const my = ++seq;
 try { const s = await call('state?host=' + encodeURIComponent(host), null, 'GET'); if (my === seq) { S = s; lastErr = ''; } }
 catch (e) { if (my === seq) { S = null; lastErr = e.message; } }
 if (my === seq) draw();
}
async function loadLive() {
 if (!S || !S.available || !S.can_view || busy) return;
 const my = seq; busy = true; say(S.kind === 'windows' ? 'Asking the device… (Windows opens an agent PowerShell session; this takes a few seconds)' : 'Asking the device…');
 try { const d = await call('status', {host}); if (my === seq) { L = d; say(''); } }
 catch (e) { if (my === seq) say(e.message, true); }
 finally { busy = false; }
 if (my === seq) draw();
}
async function act(label, body, confirmText) {
 if (busy || (confirmText && !confirm(confirmText))) return;
 busy = true; say(label + '…');
 try { const j = await call('action', {host, ...body}); say(j.message || label + ': done'); }
 catch (e) { say(e.message, true); busy = false; return; }
 busy = false;
 await loadState();
 if (['update_signatures', 'realtime_on', 'remove_threats', 'rotate', 'escrow'].includes(body.action)) { const keep = msg; await loadLive(); say(keep); }
}
const button = (text, fn, title, danger) => h('button', {type: 'button', class: 'button secondary es-btn' + (danger ? ' es-danger' : ''), text, title, onclick: fn});
const actBtn = (text, body, confirmText, title) => S.can_act && !ro() && S.available && S.actions.includes(body.action) ?
 h('span', {'data-hx-change': true}, button(text, () => act(text, body, confirmText), title + (S.act_needs_approval ? ' (needs a second person\'s approval)' : ''))) : null;

function antivirusWindows(d) {
 const out = [];
 const def = d.defender;
 if (!def) out.push(h('p', {class: 'hd-empty muted', text: 'Microsoft Defender is not available on this device.'}));
 else {
  const passive = /Passive|EDR Block|SxS/.test(def.mode || '');
  out.push(h('div', {class: 'hdx-stats'}, stat('Microsoft Defender', passive ? pill('warn', def.mode) : def.antivirus ? pill('ok', def.mode || 'Active') : pill('bad', 'Off')),
   stat('Real-time protection', yes(def.realtime)), stat('Tamper protection', yes(def.tamper)), stat('Behavior monitoring', yes(def.behavior)),
   stat('Signatures', h('b', {}, def.signature_version || '—', ' ', sigAge(def.signature_updated))),
   stat('Last quick scan', def.scanning ? pill('warn', 'Scanning now') : h('b', {text: ago(def.quick_scan)})), stat('Last full scan', h('b', {text: ago(def.full_scan)})),
   def.reboot_required ? stat('Restart', pill('warn', 'Needed to finish')) : null, def.full_scan_required ? stat('Full scan', pill('warn', 'Required')) : null));
  const STATUS = {0: 'Unknown', 1: 'Detected', 2: 'Cleaned', 3: 'Quarantined', 4: 'Removed', 5: 'Allowed', 6: 'Blocked', 102: 'Quarantine failed', 103: 'Remove failed', 104: 'Allow failed', 105: 'Abandoned', 107: 'Block failed'};
  const SEV = {0: 'Unknown', 1: 'Low', 2: 'Moderate', 4: 'High', 5: 'Severe'};
  out.push(h('h3', {class: 'es-h3', text: 'Detections'}), table(['Detected', 'Threat', 'Severity', 'Status', 'Where'], (def.threats || []).map(t => [when(t.detected), t.name,
   pill(t.severity >= 4 ? 'bad' : t.severity >= 2 ? 'warn' : 'muted', SEV[t.severity] || 'Unknown'), t.active ? pill('bad', 'Active') : pill('ok', STATUS[t.status] || 'Handled'),
   h('span', {class: 'es-mono', text: (t.resources || []).join('\n') || t.process || ''})]), 'No detections recorded by Microsoft Defender.'));
  const active = (def.threats || []).some(t => t.active);
  out.push(h('div', {class: 'es-bar'}, actBtn('Quick scan', {action: 'scan_quick'}, null, 'Scan the places malware usually hides (a few minutes)'),
   actBtn('Full scan', {action: 'scan_full'}, 'Start a full Microsoft Defender scan on ' + host + '? It can take an hour or more and slows the device down.', 'Scan every file'),
   actBtn('Update signatures', {action: 'update_signatures'}, null, 'Download the newest security intelligence now'),
   def.realtime ? null : actBtn('Turn on real-time protection', {action: 'realtime_on'}, null, 'Set-MpPreference -DisableRealtimeMonitoring $false'),
   active ? actBtn('Remove active threats', {action: 'remove_threats'}, 'Let Microsoft Defender remove the active threats on ' + host + '?', 'Remove-MpThreat') : null));
 }
 if ((d.others || []).length) out.push(h('h3', {class: 'es-h3', text: 'Other antivirus registered with Windows Security'}),
  table(['Product', 'State', 'Signatures'], d.others.map(o => [o.name, yes(o.enabled, 'On', 'Off'), o.current ? pill('ok', 'Up to date') : pill('warn', 'Out of date')])));
 return out;
}
function antivirusLinux(d) {
 const out = [], c = d.clamav, m = d.mdatp;
 if (!c && !m) out.push(h('p', {class: 'hd-empty muted', text: 'No antivirus found. HyperX RMM works with ClamAV (apt install clamav clamav-daemon) and Microsoft Defender for Endpoint.'}));
 if (m) out.push(h('div', {class: 'hdx-stats'}, stat('Defender for Endpoint', m.healthy ? pill('ok', m.mode || 'Healthy') : pill('bad', 'Not healthy')),
  stat('Real-time protection', yes(m.realtime)), stat('Definitions', h('b', {}, m.signature_version || '—', ' ', sigAge(m.signature_updated))), stat('Version', m.version)));
 if (c) out.push(h('div', {class: 'hdx-stats'}, stat('ClamAV', h('b', {text: c.version || 'Installed'})), stat('Scanner daemon', yes(c.daemon, 'Running', 'Stopped')),
  stat('Signature updates', yes(c.updater, 'Running', 'Stopped')), stat('Signatures', h('b', {}, c.signature_version || '—', ' ', sigAge(c.signature_updated)))));
 const s = d.last_scan;
 if (d.scanning) out.push(h('p', {class: 'es-note', text: 'A scan started from HyperX RMM is running now.'}));
 if (s && s.started) {
  const n = (s.infected || []).length;
  out.push(h('h3', {class: 'es-h3', text: 'Last scan from HyperX RMM'}), h('div', {class: 'hdx-stats'}, stat('Started', when(s.started)), stat('Kind', s.kind === 'full' ? 'Full' : 'Quick'),
   stat('Engine', s.engine), stat('Finished', d.scanning ? pill('warn', 'Running') : h('b', {text: when(s.finished)})),
   stat('Scanned files', s.summary && s.summary['Scanned files']), stat('Infected', n ? pill('bad', String(n)) : pill('ok', '0'))),
   n ? table(['Infected file'], s.infected.map(x => [h('span', {class: 'es-mono', text: x})])) : null);
 }
 if (c || m) out.push(h('div', {class: 'es-bar'}, actBtn('Quick scan', {action: 'scan_quick'}, null, '/home, /root, /tmp, /var/tmp, /srv and /opt'),
  actBtn('Full scan', {action: 'scan_full'}, 'Start a full scan of every file on ' + host + '? It can take hours; it runs at low priority.', 'Every file system'),
  actBtn('Update signatures', {action: 'update_signatures'}, null, 'freshclam or mdatp definitions update'),
  (m ? m.realtime : c && c.daemon && c.updater) ? null : actBtn(m ? 'Turn on real-time protection' : 'Start ClamAV services', {action: 'realtime_on'}, null, m ? 'mdatp config real-time-protection' : 'clamav-daemon and clamav-freshclam')));
 return out;
}
function encryptionPart(d) {
 const out = [], stored = new Set((S.keys || []).filter(k => k.current && k.protector).map(k => k.protector.toUpperCase()));
 if (S.kind === 'windows') {
  const b = d.bitlocker;
  if (!b || !b.available) return [h('p', {class: 'hd-empty muted', text: 'BitLocker is not installed on this device.'})];
  const PROT = ['Off', 'On', 'Unknown'], CONV = ['Decrypted', 'Encrypted', 'Encrypting', 'Decrypting', 'Encryption paused', 'Decryption paused'];
  out.push(table(['Volume', 'Type', 'Protection', 'State', 'Method', 'Protectors', 'Recovery key here', ''], (b.volumes || []).map(v => {
   const rec = (v.protectors || []).filter(p => p.recovery), have = rec.filter(p => stored.has(p.id.toUpperCase()));
   return [v.mount, v.type, v.protection === 1 ? pill('ok', 'On') : v.protection === 0 ? pill(v.conversion === 0 ? 'muted' : 'warn', v.conversion === 0 ? 'Off' : 'Suspended') : pill('muted', PROT[v.protection] || 'Unknown'),
    (CONV[v.conversion] || '—') + (Number.isFinite(v.percent) && v.percent > 0 && v.percent < 100 ? ' (' + Math.round(v.percent) + '%)' : ''), v.method,
    (v.protectors || []).map(p => p.type).join(', '),
    !rec.length ? (v.protection === 0 && v.conversion === 0 ? '—' : pill('warn', 'No recovery password')) : have.length === rec.length ? pill('ok', 'Stored') : pill('bad', 'Not stored'),
    v.protection !== 0 || (v.protectors || []).length ? actBtn('New recovery password', {action: 'rotate', volume: v.mount},
     'Give ' + v.mount + ' on ' + host + ' a new recovery password? The new one is stored here first; then the old one is removed from the device (it stays here as a previous key).', 'Add a new recovery password, store it, then remove the old one') : null];
  }), 'No fixed volumes.'));
  out.push(h('div', {class: 'es-bar'}, actBtn('Store recovery keys now', {action: 'escrow'}, null, 'Read every BitLocker recovery password on the device and store it here, encrypted')));
 } else if (S.kind === 'linux') {
  const v = (d.luks && d.luks.volumes) || [];
  out.push(table(['LUKS device', 'UUID', 'Size', 'Open', 'Mounted on'], v.map(x => [h('span', {class: 'es-mono', text: x.device}), h('span', {class: 'es-mono', text: x.uuid}), x.size, x.open ? 'Yes' : 'No', (x.mounts || []).join(', ')]),
   'No LUKS volumes on this device.'), h('p', {class: 'es-note', text: 'LUKS passphrases cannot be read from a device. Type a recovery passphrase or key in below to keep it here, encrypted.'}));
 }
 return out;
}
function keysPart() {
 const out = [];
 const keys = S.keys || [];
 if (S.escrow) out.push(h('p', {class: 'es-note' + (S.escrow.ok ? '' : ' es-bad'), text: 'Last read from the device ' + ago(S.escrow.tried) + ': ' + (S.escrow.ok ? S.escrow.message : 'failed, ' + S.escrow.message)}));
 else if (S.kind === 'windows' && S.settings && S.settings.auto_escrow) out.push(h('p', {class: 'es-note', text: 'BitLocker recovery passwords are read and stored automatically once Security posture reports BitLocker on.'}));
 out.push(table(['Kind', 'Volume', 'Protector', 'State', 'Stored', 'Shown', ''], keys.map(k => [KIND[k.kind] || k.kind, k.volume, h('span', {class: 'es-mono', text: k.protector || ''}),
  k.current ? pill('ok', 'Current') : pill('muted', 'Previous' + (k.retired ? ' since ' + when(k.retired) : '')),
  h('span', {title: k.source === 'device' ? 'Read from the device' : 'Typed in'}, when(k.created) + ' · ' + k.created_by + (k.label ? ' · ' + k.label : '')),
  k.reveals ? k.reveals + '× · last ' + k.last_revealed_by + ' ' + ago(k.last_revealed) : 'Never',
  h('span', {class: 'es-actions'}, S.can_reveal && !ro() ? button('Show', () => reveal(k), 'Written to the audit log' + (S.reveal_needs_approval ? '; needs a second person\'s approval' : '')) : null,
   S.can_delete && !ro() ? button('Delete', () => del(k), 'Delete this stored key for good', true) : null)]),
  'No recovery keys stored for this device.'));
 if (shown) out.push(h('div', {class: 'es-reveal', role: 'status'}, h('div', {}, h('b', {text: (KIND[shown.kind] || shown.kind) + ' recovery key' + (shown.volume ? ' · ' + shown.volume : '')}),
  shown.protector ? h('span', {class: 'es-sub es-mono', text: ' ID ' + shown.protector}) : null),
  h('code', {class: 'es-key', text: shown.key}), h('div', {class: 'es-actions'}, button('Copy', () => navigator.clipboard?.writeText(shown.key).then(() => say('Copied')).catch(() => say('Copy it by hand', true))),
   button('Hide', () => { shown = null; draw(); })), h('p', {class: 'es-sub', text: 'Your request is in the audit log. This hides itself in a minute.'})));
 if (S.can_act && !ro()) out.push(addForm());
 return out;
}
function addForm() {
 const kind = h('select', {'aria-label': 'Kind'}, Object.entries(KIND).map(([k, v]) => h('option', {value: k, text: v})));
 kind.value = S.kind === 'windows' ? 'bitlocker' : S.kind === 'linux' ? 'luks' : 'filevault';
 const vol = h('input', {type: 'text', maxlength: 120, placeholder: S.kind === 'windows' ? 'C:' : S.kind === 'linux' ? '/dev/sda3' : 'Macintosh HD'});
 const prot = h('input', {type: 'text', maxlength: 40, placeholder: '{XXXXXXXX-XXXX-…} (BitLocker, optional)'});
 const note = h('input', {type: 'text', maxlength: 200, placeholder: 'Where it came from'});
 const key = h('input', {type: 'password', maxlength: 1024, autocomplete: 'off', placeholder: 'The recovery key or passphrase'});
 const save = async () => {
  if (busy) return; busy = true; say('Storing the key…');
  try { const j = await call('keys/add', {host, kind: kind.value, volume: vol.value.trim(), protector: prot.value.trim(), label: note.value.trim(), recovery_key: key.value});
   key.value = ''; say(j.created ? 'Key stored' : 'This key was already stored'); }
  catch (e) { say(e.message, true); }
  finally { busy = false; }
  await loadState();
 };
 return h('details', {class: 'es-add'}, h('summary', {text: 'Add a recovery key by hand'}),
  h('p', {class: 'es-note', text: 'For a FileVault personal recovery key, a LUKS passphrase, or a BitLocker key from somewhere else. It is stored encrypted and never shown in a list.'}),
  h('div', {class: 'es-form'}, h('label', {}, 'Kind', kind), h('label', {}, 'Volume', vol), h('label', {}, 'Protector ID', prot), h('label', {}, 'Note', note),
   h('label', {class: 'es-wide'}, 'Key', key), h('div', {class: 'es-wide'}, button('Store key', save))));
}
let hideTimer = null;
async function reveal(k) {
 if (busy || !confirm('Show the ' + (KIND[k.kind] || k.kind) + ' recovery key' + (k.volume ? ' for ' + k.volume : '') + ' of ' + host + '? Your request is written to the audit log.')) return;
 busy = true; say('Asking for the key…');
 try { shown = await call('keys/reveal', {host, id: k.id}); say(''); clearTimeout(hideTimer); hideTimer = setTimeout(() => { shown = null; draw(); }, 60000); }
 catch (e) { say(e.message, true); }
 finally { busy = false; }
 await loadState();
}
async function del(k) {
 if (busy || !confirm('Delete this stored ' + (KIND[k.kind] || k.kind) + ' recovery key of ' + host + ' for good? If the disk still uses it and the device asks for it, it cannot be recovered from HyperX RMM.')) return;
 busy = true;
 try { await call('keys/delete', {host, id: k.id}); say('Key deleted'); }
 catch (e) { say(e.message, true); }
 finally { busy = false; }
 await loadState();
}
function draw() {
 const box = $('hd-endsec');
 if (!box) return;
 if (!S) { box.replaceChildren(card(h('p', {class: 'hd-empty muted', text: lastErr || 'Loading…'}))); return; }
 if (!S.can_view) { box.replaceChildren(card(h('p', {class: 'hd-empty muted', text: 'Your role does not include Antivirus and encryption. Ask a HyperX RMM administrator.'}))); return; }
 const parts = [];
 if (!S.available) parts.push(h('p', {class: 'es-note', text: (S.kind === null ? 'Live antivirus and encryption details need a Windows or Linux device that HyperX RMM can reach.' : 'The device cannot be asked now: ' + (S.reason || 'not available')) + ' Stored recovery keys are below.'}));
 else if (!L) parts.push(h('p', {class: 'hd-empty muted', text: 'Not checked yet.'}));
 else {
  parts.push(h('h3', {class: 'es-h3', text: 'Antivirus'}), ...(S.kind === 'windows' ? antivirusWindows(L) : antivirusLinux(L)));
  parts.push(h('h3', {class: 'es-h3', text: 'Disk encryption'}), ...encryptionPart(L));
 }
 parts.push(h('h3', {class: 'es-h3', text: 'Recovery keys stored in HyperX RMM'}), ...keysPart());
 box.replaceChildren(card(...parts));
}
function card(...body) {
 const head = h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Antivirus & encryption'}), h('p', {text: 'Live from the device, with scans, signature updates and recovery keys'})),
  h('div', {class: 'es-head'}, h('span', {id: 'es-msg', class: 'es-msg' + (bad ? ' es-bad' : ''), text: msg}), S && S.available && S.can_view ? button(L ? 'Check again' : 'Check device', () => loadLive(), 'Ask the device now') : null));
 return h('article', {class: 'panel hd-panel es-card'}, head, ...body);
}
function route() {
 const name = deviceName();
 if (!$('hd-endsec')) return;
 if (name !== host) { host = name; S = L = shown = null; msg = ''; seq++; if (host) draw(); }
 if (host && securityOpen() && !S) loadState().then(() => { if (S && S.available && S.can_view && !L && securityOpen()) loadLive(); });
}
document.addEventListener('click', e => { if (e.target.closest('#device [data-hd-tab="security"]')) setTimeout(route, 0); });
window.addEventListener('hashchange', () => setTimeout(route, 0));
setTimeout(route, 0);

// ------------------------------------------------------------------------------------------------- Recovery keys page
let F = null, fbusy = false;
async function fleet() {
 if (location.hash !== '#recovery-keys' || fbusy || !$('rk-body')) return;
 fbusy = true;
 try { F = await call('keys/list', {}); $('rk-msg').textContent = ''; }
 catch (e) { F = null; $('rk-msg').textContent = e.message; }
 finally { fbusy = false; }
 drawFleet();
}
function drawFleet() {
 const body = $('rk-body'); if (!body || !F) return;
 const q = ($('rk-search').value || '').trim().toLowerCase();
 const byHost = new Map();
 for (const k of F.keys) { const s = byHost.get(k.host) || {current: 0, previous: 0, kinds: new Set()}; s[k.current ? 'current' : 'previous']++; s.kinds.add(KIND[k.kind] || k.kind); byHost.set(k.host, s); }
 const bl = F.bitlocker || [], missing = bl.filter(x => !(F.keys.some(k => k.host === x && k.kind === 'bitlocker' && k.current)));
 const failed = Object.entries(F.escrow || {}).filter(([, v]) => !v.ok);
 const kpi = (label, value, detail, level) => h('article', {class: 'card kpi', 'data-level': level}, h('div', {class: 'label', text: label}), h('div', {class: 'value', text: value}), h('div', {class: 'detail', text: detail}));
 $('rk-kpis').replaceChildren(kpi('BitLocker devices', String(bl.length), 'reported by Security posture', bl.length ? 'healthy' : 'unknown'),
  kpi('Without a stored key', String(missing.length), missing.length ? 'stored automatically when they are online' : 'every BitLocker device', missing.length ? 'warning' : 'healthy'),
  kpi('Devices with keys', String(byHost.size), F.keys.length + ' key' + (F.keys.length === 1 ? '' : 's') + ' in all', 'healthy'),
  kpi('Last read failed', String(failed.length), failed.length ? 'tried again every 6 hours' : 'no problems', failed.length ? 'warning' : 'healthy'));
 const link = name => h('a', {href: '#device/' + encodeURIComponent(name) + '/agents', text: name, title: 'Open the device; recovery keys are on its Security tab'});
 const hosts = [...new Set([...bl, ...byHost.keys()])].filter(x => !q || x.toLowerCase().includes(q)).sort();
 body.replaceChildren(table(['Device', 'BitLocker', 'Keys', 'Kinds', 'Last read from the device'], hosts.map(x => {
  const s = byHost.get(x), e = (F.escrow || {})[x];
  return [link(x), bl.includes(x) ? (missing.includes(x) ? pill('warn', 'On · no key stored') : pill('ok', 'On · key stored')) : '—',
   s ? s.current + ' current' + (s.previous ? ', ' + s.previous + ' previous' : '') : '—', s ? [...s.kinds].join(', ') : '—',
   e ? (e.ok ? ago(e.tried) + ' · ' + e.message : h('span', {class: 'es-bad', text: ago(e.tried) + ' · ' + e.message})) : '—'];
 }), q ? 'No device matches the filter.' : 'No recovery keys yet. BitLocker keys are stored automatically; FileVault and LUKS keys are added on each device\'s Security tab.'));
 const s = F.settings || {};
 $('rk-note').textContent = s.auto_escrow ? 'BitLocker recovery passwords of online Windows devices are read and stored automatically, and checked again every ' + s.escrow_days + ' days. Settings: /etc/hyperx-rmm/remote/endpoint-security.json.' : 'Automatic storing of BitLocker keys is off (/etc/hyperx-rmm/remote/endpoint-security.json). Use Store recovery keys now on a device\'s Security tab.';
}
if ($('rk-search')) $('rk-search').addEventListener('input', drawFleet);
if ($('rk-refresh')) $('rk-refresh').addEventListener('click', fleet);
window.addEventListener('hashchange', () => setTimeout(fleet, 0));
setTimeout(fleet, 300);
setInterval(() => { if (!document.hidden) fleet(); }, 60000);
})();
