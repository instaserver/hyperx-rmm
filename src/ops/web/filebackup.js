/* HX FILE BACKUP 1.0: the device page's Backup tab. Files and folders of this device, encrypted on the device and kept
 * in S3-compatible storage or on a Proxmox Backup Server, on a schedule; Back up now, Restore (onto this device or another
 * agent with the same operating system) and the run history.
 * HX IMAGE BACKUP 1.0: full-machine images of the same device in S3 storage, and the recovery kit for bare-metal restore.
 * Data: GET /updates/command/file-backup/api/state?host=NAME, changes: POST /updates/command/file-backup/api/<action>.
 * The tab adds itself next to Documentation, so the device page markup stays as it is. Everything is shown as text.
 * Change controls (data-hx-change) are left out when the role may not use them; the server refuses them anyway. */
(() => {
'use strict';
const API = '/updates/command/file-backup/api/';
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
const add = (e, ...k) => { for (const x of k.flat()) if (x !== null && x !== undefined && x !== false) e.append(x); };
const when = t => t ? new Date(t * 1000).toLocaleString(undefined, {year: 'numeric', month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit'}) : '—';
const size = n => typeof n !== 'number' ? '—' : n < 1024 ? n + ' bytes' : n < 1048576 ? (n / 1024).toFixed(1) + ' KB' : n < 1073741824 ? (n / 1048576).toFixed(1) + ' MB' : (n / 1073741824).toFixed(2) + ' GB';
const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const STATE = {queued: 'Queued', running: 'Running', success: 'Succeeded', warning: 'Succeeded with warnings', failed: 'Failed', interrupted: 'Interrupted', missed: 'Missed', cancelled: 'Stopped'};
const OP = {backup: 'Backup', restore: 'Restore', test: 'Storage test', image: 'Image', image_test: 'Image check'};
let D = null, host = null, busy = false, restoring = null, editing = null, msg = null, timer = null, kitFor = null;
const ro = () => !D || D.read_only === true || (typeof window.hxReadOnly === 'function' && window.hxReadOnly() === true);
const canSet = () => !ro() && D.can_settings === true;
const canRun = () => !ro() && D.can_run === true;
function deviceName() { const m = /^#device\/([A-Za-z0-9][A-Za-z0-9-]{0,63})\//.exec(location.hash); return m ? m[1].toUpperCase() : null; }

function mount() {
 const root = $('device'); if (!root || $('hd-fb')) return !!$('hd-fb');
 const tabs = root.querySelector('.hd-tabs'), docsTab = root.querySelector('[data-hd-tab="docs"]'), docsPanel = root.querySelector('[data-hd-panel="docs"]');
 if (!tabs || !docsPanel) return false;
 const b = h('button', {type: 'button', 'data-hd-tab': 'backup', 'aria-pressed': 'false', text: 'Backup'});
 if (docsTab) docsTab.after(b); else tabs.append(b);
 docsPanel.after(h('div', {'data-hd-panel': 'backup', hidden: true}, h('div', {id: 'hd-fb'})));
 b.addEventListener('click', () => {
  for (const x of root.querySelectorAll('[data-hd-tab]')) x.setAttribute('aria-pressed', String(x === b));
  for (const p of root.querySelectorAll('[data-hd-panel]')) p.hidden = p.dataset.hdPanel !== 'backup';
  load(true);
 });
 return true;
}
const visible = () => { const p = document.querySelector('#device [data-hd-panel="backup"]'); return p && !p.hidden; };

async function load(force) {
 const name = deviceName();
 if (!name || !$('hd-fb') || (!force && !visible())) return;
 if (name !== host) { host = name; D = null; restoring = editing = msg = kitFor = null; render(); }
 try {
  const r = await fetch(API + 'state?host=' + encodeURIComponent(name), {cache: 'no-store', credentials: 'same-origin', headers: {'X-HX-FileBackup': '1'}});
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw Error(j.error || 'File backup is unavailable');
  if (name !== host) return;
  D = j; render();
 } catch (e) { if (!D) { $('hd-fb').replaceChildren(h('p', {class: 'hd-empty', text: e.message})); } }
 clearTimeout(timer);
 if (D && D.runs.some(r => r.state === 'queued' || r.state === 'running')) timer = setTimeout(() => load(), 8000);
}

async function post(action, body) {
 busy = true; render();
 try {
  const r = await fetch(API + action, {method: 'POST', credentials: 'same-origin', headers: {'Content-Type': 'application/json', 'X-HX-FileBackup': '1'}, body: JSON.stringify(body)});
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw Error(j.error || 'Request failed');
  return j;
 } finally { busy = false; }
}
async function act(action, body, ok, after) {
 try { const j = await post(action, body); msg = {text: typeof ok === 'function' ? ok(j) : ok}; if (after) after(j); }
 catch (e) { msg = {text: e.message, bad: true}; }
 await load(true);
}

function lines(v) { return String(v || '').split('\n').map(x => x.trim()).filter(Boolean); }
function targetName(id) { const t = (D.targets || []).find(x => x.id === id); return t ? t.name : 'storage removed'; }

// ---------------------------------------------------------------------------------------------- the plan
function planView() {
 const p = D.plan, box = h('article', {class: 'panel hd-panel'});
 const head = h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'File backup plan'}),
  h('p', {text: p ? (p.enabled ? `${p.days.map(d => DAYS[d]).join(', ')} at ${p.at} (server time) to ${targetName(p.target)} · keeps ${p.keep} · next ${when(D.next)}` : 'Paused: nothing runs on schedule') : 'No backup plan for this device yet.'})));
 const tools = h('div', {class: 'fb-tools'});
 if (p && canRun()) tools.append(h('button', {type: 'button', class: 'button', 'data-hx-change': '', disabled: busy || !D.online || running(), text: 'Back up now',
  onclick: () => act('run', {host}, 'Backup started')}));
 if (canSet()) tools.append(h('button', {type: 'button', class: 'button secondary', 'data-hx-change': '', disabled: busy, text: p ? 'Edit plan' : 'Set up backup', onclick: () => { editing = 'plan'; render(); }}));
 head.append(tools); box.append(head);
 if (!D.online) box.append(h('p', {class: 'fb-note', text: `${host} is offline: backups wait for it (a scheduled one is tried again for 12 hours).`}));
 if (p) box.append(h('dl', {class: 'hd-info'},
  h('dt', {text: 'Backs up'}), h('dd', {text: p.paths.join('\n'), class: 'fb-pre'}),
  h('dt', {text: 'Leaves out'}), h('dd', {text: p.excludes.length ? p.excludes.join('  ') : 'Nothing'}),
  h('dt', {text: 'Time limit'}), h('dd', {text: p.hours + ' h per run'}),
  ...(D.platform === 'windows' ? [h('dt', {text: 'Open files'}), h('dd', {text: p.vss ? 'Read from a shadow copy (VSS)' : 'Read live (open files may be skipped)'})] : []),
  h('dt', {text: 'Changed'}), h('dd', {text: `${when(p.updated)} by ${p.updated_by}`})));
 if (editing === 'plan') box.append(planForm(p));
 return box;
}
const running = () => D.runs.some(r => r.state === 'queued' || r.state === 'running');

function planForm(p) {
 const targets = (D.targets || []).filter(t => t.platforms.includes(D.platform));
 if (!targets.length) return h('p', {class: 'fb-note', text: `Add a storage target first (Storage targets, below)${D.platform === 'windows' ? ': Windows devices need S3 storage' : ''}.`});
 const win = D.platform === 'windows';
 const f = h('form', {class: 'dx-form'});
 const sel = h('select', {name: 'target'}, targets.map(t => h('option', {value: t.id, text: `${t.name} · ${t.label}`})));
 if (p) sel.value = p.target;
 const days = h('div', {class: 'fb-days'}, DAYS.map((d, i) => h('label', {class: 'dx-check'}, h('input', {type: 'checkbox', name: 'day' + i, checked: p ? p.days.includes(i) : true}), d)));
 const hours = h('select', {name: 'hours'}, (D.hours || [4]).map(x => h('option', {value: String(x), text: x + ' h'}))); hours.value = String(p ? p.hours : 4);
 add(f, h('h3', {text: p ? 'Change the backup plan' : 'Set up file backup'}),
  h('label', {}, 'Storage', sel),
  h('label', {}, 'Folders and files to back up, one per line', h('textarea', {name: 'paths', rows: 4, spellcheck: 'false', required: true,
   placeholder: win ? 'C:\\Users\nD:\\Data' : '/etc\n/home\n/srv/data', value: p ? p.paths.join('\n') : ''})),
  h('label', {}, 'Leave out (patterns, one per line, matched against the full path and the name)', h('textarea', {name: 'excludes', rows: 2, spellcheck: 'false',
   placeholder: win ? '*.tmp\n*\\AppData\\Local\\Temp\\*' : '*.tmp\n/home/*/.cache', value: p ? p.excludes.join('\n') : ''})),
  h('div', {class: 'fb-row'}, h('label', {}, 'Days', days), h('label', {}, 'Time (server time)', h('input', {type: 'time', name: 'at', required: true, value: p ? p.at : '01:30'})),
   h('label', {}, 'Backups to keep', h('input', {type: 'number', name: 'keep', min: 1, max: 365, required: true, value: p ? p.keep : 14})),
   h('label', {}, 'Time limit', hours)),
  win ? h('label', {class: 'dx-check'}, h('input', {type: 'checkbox', name: 'vss', checked: p ? p.vss : true}), 'Read open files from a shadow copy (VSS)') : null,
  h('label', {class: 'dx-check'}, h('input', {type: 'checkbox', name: 'enabled', checked: p ? p.enabled : true}), 'Run on schedule'),
  h('div', {class: 'dx-actions'}, h('button', {type: 'submit', class: 'button', disabled: busy, text: 'Save plan'}),
   h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: () => { editing = null; render(); }}),
   p ? h('button', {type: 'button', class: 'button secondary dx-danger', text: 'Delete plan', onclick: () => {
    if (confirm(`Delete the backup plan of ${host}? Backups already stored stay where they are.`)) act('plan_delete', {host}, 'Plan deleted', () => { editing = null; });
   }}) : null));
 f.addEventListener('submit', ev => {
  ev.preventDefault(); const e = f.elements;
  const plan = {target: e.target.value, paths: lines(e.paths.value), excludes: lines(e.excludes.value), days: DAYS.map((_, i) => i).filter(i => e['day' + i].checked),
   at: e.at.value, keep: Number(e.keep.value), hours: Number(e.hours.value), vss: win ? e.vss.checked : true, enabled: e.enabled.checked};
  act('plan', {host, plan}, 'Plan saved', () => { editing = null; });
 });
 return f;
}

// ---------------------------------------------------------------------------------------------- full-machine image
const DISKS = {system: 'System disk (the disks Windows or Linux starts from)', all: 'Every internal disk'};
function imageView() {
 const p = D.image_plan, box = h('article', {class: 'panel hd-panel'});
 const head = h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Full-machine image'}),
  h('p', {text: p ? (p.enabled ? `${p.days.map(d => DAYS[d]).join(', ')} at ${p.at} (server time) to ${targetName(p.target)} · keeps ${p.keep} · next ${when(D.image_next)}` : 'Paused: no image is made on schedule')
   : 'Every partition of the disks, for a bare-metal restore onto the same or a new disk. No image plan yet.'})));
 const tools = h('div', {class: 'fb-tools'});
 if (p && canRun()) tools.append(h('button', {type: 'button', class: 'button', 'data-hx-change': '', disabled: busy || !D.online || running(), text: 'Make image now',
  onclick: () => act('image_run', {host}, 'Image backup started')}));
 if (p && canRun()) tools.append(h('button', {type: 'button', class: 'button secondary', 'data-hx-change': '', disabled: busy || !D.online || running(), text: 'Check disks and storage',
  onclick: () => act('image_test', {host, target: p.target}, 'Check started: see Runs')}));
 if (canSet()) tools.append(h('button', {type: 'button', class: 'button secondary', 'data-hx-change': '', disabled: busy, text: p ? 'Edit image plan' : 'Set up image backup', onclick: () => { editing = 'image'; render(); }}));
 head.append(tools); box.append(head);
 if (p) box.append(h('dl', {class: 'hd-info'},
  h('dt', {text: 'Disks'}), h('dd', {text: DISKS[p.disks] || p.disks}),
  h('dt', {text: 'Time limit'}), h('dd', {text: p.hours + ' h per image'}),
  h('dt', {text: 'How'}), h('dd', {text: D.platform === 'windows' ? 'NTFS volumes from a shadow copy (VSS), only the space in use; other partitions whole' :
   'Whole partitions; LVM logical volumes from a snapshot when the volume group has free space, only their extents'}),
  h('dt', {text: 'Changed'}), h('dd', {text: `${when(p.updated)} by ${p.updated_by}`})));
 if (editing === 'image') box.append(imageForm(p));
 const pts = D.image_points || [];
 if (pts.length) {
  const rows = pts.map(pt => h('tr', {},
   h('td', {text: when(pt.created)}), h('td', {text: targetName(pt.target)}),
   h('td', {text: pt.disks.map(d => `${d.model || 'Disk ' + d.n} ${size(d.size)} (${d.parts.length} partitions)`).join('; ')}),
   h('td', {text: size(pt.bytes)}), h('td', {text: size(pt.size)}),
   h('td', {}, pt.live ? h('span', {class: 'fb-state', 'data-state': 'warning', title: 'A partition was read while in use: the recovery kit checks its file system after the restore', text: 'Read in use'})
    : h('span', {class: 'fb-state', 'data-state': 'success', text: 'Consistent'})),
   h('td', {}, canRun() ? h('button', {type: 'button', class: 'button secondary', 'data-hx-change': '', disabled: busy, text: 'Restore…',
    onclick: () => { kitFor = kitFor === pt.id ? null : pt.id; render(); }}) : null)));
  box.append(h('div', {class: 'hd-table-wrap'}, h('table', {class: 'hd-table'}, h('thead', {}, h('tr', {}, ['Made', 'Storage', 'Disks', 'Read', 'Stored', 'State', ''].map(x => h('th', {scope: 'col', text: x})))), h('tbody', {}, rows))));
 } else if (p) box.append(h('p', {class: 'hd-empty', text: 'No image of this device yet.'}));
 const pt = pts.find(x => x.id === kitFor);
 if (pt) box.append(kitView(pt));
 return box;
}

function imageForm(p) {
 const targets = (D.targets || []).filter(t => t.kind === 's3');
 if (!targets.length) return h('p', {class: 'fb-note', text: 'Add an S3 storage target first (Storage targets, below): images are kept in S3 storage.'});
 const f = h('form', {class: 'dx-form'});
 const sel = h('select', {name: 'target'}, targets.map(t => h('option', {value: t.id, text: `${t.name} · ${t.where}`}))); if (p) sel.value = p.target;
 const disks = h('select', {name: 'disks'}, Object.entries(DISKS).map(([k, v]) => h('option', {value: k, text: v}))); disks.value = p ? p.disks : 'system';
 const days = h('div', {class: 'fb-days'}, DAYS.map((d, i) => h('label', {class: 'dx-check'}, h('input', {type: 'checkbox', name: 'day' + i, checked: p ? p.days.includes(i) : i === 5}), d)));
 const hours = h('select', {name: 'hours'}, (D.image_hours || [8]).map(x => h('option', {value: String(x), text: x + ' h'}))); hours.value = String(p ? p.hours : 8);
 add(f, h('h3', {text: p ? 'Change the image plan' : 'Set up image backup'}),
  h('p', {class: 'fb-note', text: 'An image holds every partition of the disks, so it can be put back on a new disk when the computer will not start. ' +
   'It is encrypted on the device with the storage target\'s passphrase.'}),
  h('div', {class: 'fb-row'}, h('label', {}, 'Storage', sel), h('label', {}, 'Disks', disks)),
  h('div', {class: 'fb-row'}, h('label', {}, 'Days', days), h('label', {}, 'Time (server time)', h('input', {type: 'time', name: 'at', required: true, value: p ? p.at : '02:00'})),
   h('label', {}, 'Images to keep', h('input', {type: 'number', name: 'keep', min: 1, max: 60, required: true, value: p ? p.keep : 4})),
   h('label', {}, 'Time limit', hours)),
  h('label', {class: 'dx-check'}, h('input', {type: 'checkbox', name: 'enabled', checked: p ? p.enabled : true}), 'Run on schedule'),
  h('div', {class: 'dx-actions'}, h('button', {type: 'submit', class: 'button', disabled: busy, text: 'Save image plan'}),
   h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: () => { editing = null; render(); }}),
   p ? h('button', {type: 'button', class: 'button secondary dx-danger', text: 'Delete plan', onclick: () => {
    if (confirm(`Delete the image plan of ${host}? Images already stored stay where they are.`)) act('image_plan_delete', {host}, 'Image plan deleted', () => { editing = null; });
   }}) : null));
 f.addEventListener('submit', ev => {
  ev.preventDefault(); const e = f.elements;
  const plan = {target: e.target.value, disks: e.disks.value, days: DAYS.map((_, i) => i).filter(i => e['day' + i].checked), at: e.at.value,
   keep: Number(e.keep.value), hours: Number(e.hours.value), enabled: e.enabled.checked};
  act('image_plan', {host, plan}, 'Image plan saved', () => { editing = null; });
 });
 return f;
}

function kitView(pt) {
 const t = (D.targets || []).find(x => x.id === pt.target);
 const box = h('div', {class: 'dx-form fb-kit'}, h('h3', {text: `Bare-metal restore of the image of ${when(pt.created)}`}),
  h('ol', {},
   h('li', {text: 'Download the recovery kit below and copy it to a USB stick (or anywhere the computer can fetch it). It holds no secret.'}),
   h('li', {text: 'Start the computer to restore (or its replacement, with a disk at least as large) from a Linux live USB that has python3 and openssl, ' +
    'for example Ubuntu Desktop ("Try Ubuntu"). Connect it to the network.'}),
   h('li', {}, 'Open a terminal and run ', h('code', {class: 'fb-pre', text: 'sudo python3 hx-recovery-' + host + '-….py'}),
    '. It lists the disks, asks which one to write and for the S3 secret key and the encryption passphrase', t ? ` (vault secrets ${t.secret_name} and ${t.key_name})` : '', '.'),
   h('li', {text: 'Type the confirmation it asks for. When it has finished, remove the USB stick and start the computer from its disk.'})),
  h('p', {class: 'fb-note', text: '--verify checks the whole image without writing anything; --disk 0=vm.raw restores into a disk image file for a virtual machine; ' +
   '--list shows every image of this device in the bucket, so the kit works even when this server is gone. Keep one kit per device somewhere safe.'}),
  pt.live ? h('p', {class: 'fb-note fb-warn', text: 'A partition of this image was read while in use; the kit checks its file system after the restore.'}) : null,
  h('div', {class: 'dx-actions'}, h('button', {type: 'button', class: 'button', 'data-hx-change': '', disabled: busy, text: 'Download recovery kit', onclick: () => downloadKit(pt)}),
   h('button', {type: 'button', class: 'button secondary', text: 'Close', onclick: () => { kitFor = null; render(); }})));
 return box;
}

async function downloadKit(pt) {
 try {
  const j = await post('image_kit', {host, point: pt.id});
  const url = URL.createObjectURL(new Blob([j.text], {type: 'text/x-python'}));
  const a = h('a', {href: url, download: j.name}); document.body.append(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 10000);
  msg = {text: `Recovery kit ${j.name} downloaded`};
 } catch (e) { msg = {text: e.message, bad: true}; }
 render();
}

// ---------------------------------------------------------------------------------------------- recovery points
function pointsView() {
 const box = h('article', {class: 'panel hd-panel'}, h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'File backups you can restore'}),
  h('p', {text: 'Newest first. A restore checks the archive\'s seal before anything is written.'}))));
 if (!D.points.length) { box.append(h('p', {class: 'hd-empty', text: 'No backups of this device yet.'})); return box; }
 const rows = D.points.map(pt => h('tr', {},
  h('td', {text: when(pt.created)}), h('td', {text: targetName(pt.target)}),
  h('td', {text: pt.kind === 'pbs' ? (pt.archives || []).join(', ') : `${pt.files ?? '—'} files`}), h('td', {text: size(pt.size)}),
  h('td', {}, canRun() ? h('button', {type: 'button', class: 'button secondary', 'data-hx-change': '', disabled: busy || !restorable(pt), text: 'Restore…',
   title: restorable(pt) ? null : `${host} is ${D.online ? 'busy' : 'offline'} and no other ${OS[pt.platform] || pt.platform} device is online to restore onto`,
   onclick: () => { restoring = pt.id; render(); }}) : null)));
 box.append(h('div', {class: 'hd-table-wrap'}, h('table', {class: 'hd-table'}, h('thead', {}, h('tr', {}, ['Made', 'Storage', 'Contents', 'Stored', ''].map(x => h('th', {scope: 'col', text: x})))), h('tbody', {}, rows))));
 const pt = D.points.find(x => x.id === restoring);
 if (pt) box.append(restoreForm(pt));
 return box;
}

// Restore onto this device or onto another enrolled agent with the same operating system (the source may be offline).
const OS = {linux: 'Linux', windows: 'Windows'};
const selfReady = () => D.online && !running();
const others = pt => (D.restore_to || []).filter(a => a.platform === pt.platform);
const restorable = pt => selfReady() || others(pt).some(a => a.online);

function restoreForm(pt) {
 const pbs = pt.kind === 'pbs', win = D.platform === 'windows';
 const f = h('form', {class: 'dx-form'});
 const folder = h('input', {name: 'folder', value: D.default_folder || '', spellcheck: 'false'});
 const alt = others(pt);
 const to = h('select', {name: 'to'},
  h('option', {value: host, disabled: !selfReady(), selected: selfReady(), text: `${host} (this device${D.online ? (running() ? ', busy' : '') : ', offline'})`}),
  alt.map(a => h('option', {value: a.name, disabled: !a.online, text: a.name + (a.online ? '' : ' (offline)')})));
 if (!selfReady()) { const first = alt.find(a => a.online); if (first) to.value = first.name; }
 const where = h('span', {}), elsewhere = h('p', {class: 'fb-note', hidden: true});
 const sync = () => { where.textContent = 'Folder on ' + to.value; elsewhere.hidden = to.value === host;
  elsewhere.textContent = `The files from ${host}'s backup are written on ${to.value}. ${host} does not need to be online.`; };
 to.addEventListener('change', sync); sync();
 const confirmBox = h('input', {name: 'confirm', placeholder: 'OVERWRITE', autocomplete: 'off'});
 const orig = h('div', {class: 'fb-note fb-warn', hidden: true}, 'Files at their original location are replaced by the backed-up copies. Type OVERWRITE to confirm: ', confirmBox);
 const mode = h('div', {class: 'fb-row'},
  h('label', {class: 'dx-check'}, h('input', {type: 'radio', name: 'mode', value: 'folder', checked: true}), 'Into a new folder'),
  pbs ? null : h('label', {class: 'dx-check'}, h('input', {type: 'radio', name: 'mode', value: 'original'}), 'Over the original location'));
 mode.addEventListener('change', () => { const o = f.elements.mode.value === 'original'; orig.hidden = !o; folder.closest('label').hidden = o; });
 add(f, h('h3', {text: `Restore the backup of ${when(pt.created)}`}),
  alt.length ? h('label', {}, 'Restore onto', to) : null, elsewhere, mode, h('label', {}, where, folder), orig,
  pbs ? h('div', {}, h('p', {class: 'fb-note', text: 'Each folder is restored into its own subfolder.'}),
   ...(pt.archives || []).map(a => h('label', {class: 'dx-check'}, h('input', {type: 'checkbox', name: 'archive', value: a, checked: true}), a)))
   : h('label', {}, 'Only these folders or files (optional, one per line, as backed up)', h('textarea', {name: 'only', rows: 2, spellcheck: 'false',
     placeholder: (pt.paths || []).join('\n')})),
  h('div', {class: 'dx-actions'}, h('button', {type: 'submit', class: 'button', disabled: busy, text: 'Start restore'}),
   h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: () => { restoring = null; render(); }})));
 f.addEventListener('submit', ev => {
  ev.preventDefault(); const e = f.elements, m = e.mode.value || 'folder';
  const body = {host, point: pt.id, mode: m};
  if (to.value !== host) body.to = to.value;
  if (m === 'folder') body.folder = folder.value.trim();
  else body.confirm = confirmBox.value.trim();
  if (pbs) body.archives = [...f.querySelectorAll('input[name="archive"]:checked')].map(x => x.value);
  else body.only = lines(e.only.value);
  act('restore', body, j => j.to && j.to !== host ? `Restore started on ${j.to} into ${j.dest}. Follow it on ${j.to}'s Backup tab.` : `Restore started into ${j.dest}`,
   () => { restoring = null; });
 });
 return f;
}

// ---------------------------------------------------------------------------------------------- runs
function runsView() {
 const box = h('article', {class: 'panel hd-panel'}, h('div', {class: 'hd-panel-head'}, h('div', {}, h('h2', {text: 'Runs'}),
  h('p', {text: 'Each run is also in Script Library history with its full output, and every vault read is in the audit log.'}))));
 if (!D.runs.length) { box.append(h('p', {class: 'hd-empty', text: 'Nothing has run yet.'})); return box; }
 const rows = D.runs.map(r => h('tr', {},
  h('td', {text: when(r.created)}), h('td', {text: OP[r.op] || r.op}), h('td', {text: r.trigger === 'schedule' ? 'Schedule' : r.actor.replace(/^File backup · /, '')}),
  h('td', {}, h('span', {class: 'fb-state', 'data-state': r.state, text: STATE[r.state] || r.state})),
  h('td', {class: 'fb-msg', text: r.message || (r.state === 'running' ? 'Working…' : '')}),
  h('td', {}, (r.state === 'running' && canRun()) ? h('button', {type: 'button', class: 'button secondary', 'data-hx-change': '', text: 'Stop',
   onclick: () => { if (confirm('Stop this run on ' + host + '?')) act('cancel', {run: r.id}, 'Stopping'); }}) : null)));
 box.append(h('div', {class: 'hd-table-wrap'}, h('table', {class: 'hd-table'}, h('thead', {}, h('tr', {}, ['Started', 'What', 'By', 'Result', 'Details', ''].map(x => h('th', {scope: 'col', text: x})))), h('tbody', {}, rows))));
 return box;
}

// ---------------------------------------------------------------------------------------------- storage targets
const FIELDS = {
 s3: [['endpoint', 'Endpoint (blank for Amazon S3), e.g. https://s3.example.com'], ['region', 'Region, e.g. us-east-1'], ['bucket', 'Bucket'],
      ['prefix', 'Folder inside the bucket, e.g. hyperx-files/'], ['access_key', 'Access key ID'],
      ['secret_name', 'Vault secret with the secret access key, e.g. FILE_BACKUP_S3'], ['key_name', 'Vault secret with the encryption passphrase, e.g. FILE_BACKUP_KEY']],
 pbs: [['server', 'Server, e.g. pbs.example.com'], ['port', 'Port (blank: 8007)'], ['datastore', 'Datastore'], ['namespace', 'Namespace (blank: root)'],
       ['auth_id', 'API token ID, e.g. backup@pbs!hyperx-files'], ['fingerprint', 'Server certificate fingerprint (blank if publicly trusted)'],
       ['secret_name', 'Vault secret with the API token secret, e.g. FILE_BACKUP_PBS'], ['key_name', 'Vault secret with the PBS key file, e.g. FILE_BACKUP_PBS_KEY']]};

function targetsView() {
 const box = h('details', {class: 'panel hd-panel fb-targets', open: editing && editing.startsWith('target') ? true : null},
  h('summary', {}, h('strong', {text: 'Storage targets'}), ` · ${(D.targets || []).length} configured, shared by every device`));
 box.append(h('p', {class: 'fb-note', text: 'Secrets are never typed here: put them in Automation › Script Library › Secrets and name them below. ' +
  'Keep a copy of the encryption key away from this server: without it no backup can be opened.'}));
 if (D.vault_readable === false) box.append(h('p', {class: 'fb-note fb-warn', text: 'The secrets vault cannot be read right now, so missing secrets are not checked.'}));
 for (const t of D.targets || []) {
  box.append(h('div', {class: 'dx-card'}, h('div', {class: 'dx-head'}, h('h3', {text: t.name}), h('span', {class: 'dx-kind', text: t.label}),
   canSet() ? h('div', {class: 'dx-tools'},
    h('button', {type: 'button', class: 'button secondary', 'data-hx-change': '', text: 'Edit', onclick: () => { editing = 'target:' + t.id; render(); }}),
    canRun() && D.online && t.platforms.includes(D.platform) ? h('button', {type: 'button', class: 'button secondary', 'data-hx-change': '', disabled: busy || running(), text: 'Test from ' + host,
     onclick: () => act('test', {host, target: t.id}, 'Test started: see Runs')}) : null,
    h('button', {type: 'button', class: 'button secondary dx-danger', 'data-hx-change': '', text: 'Delete',
     onclick: () => { if (confirm(`Delete the storage target ${t.name}? Backups stored there are not deleted.`)) act('target_delete', {id: t.id}, 'Storage target deleted'); }})) : null),
   h('div', {class: 'dx-desc', text: `${t.where} · vault secrets ${t.secret_name} and ${t.key_name} · ${t.platforms.map(x => x[0].toUpperCase() + x.slice(1)).join(' and ')}`}),
   t.vault_missing && t.vault_missing.length ? h('div', {class: 'fb-warn', text: 'Not in the vault yet: ' + t.vault_missing.join(', ')}) : null));
  if (editing === 'target:' + t.id) box.append(targetForm(t));
 }
 if (canSet() && editing !== 'target:new') box.append(h('button', {type: 'button', class: 'button secondary', 'data-hx-change': '', text: 'Add storage target', onclick: () => { editing = 'target:new'; render(); }}));
 if (editing === 'target:new') box.append(targetForm(null));
 return box;
}

function targetForm(t) {
 const f = h('form', {class: 'dx-form'}), fields = h('div', {class: 'fb-fields'});
 const kind = h('select', {name: 'kind', disabled: !!t}, h('option', {value: 's3', text: 'S3 storage (Amazon S3, MinIO, Wasabi, Backblaze B2, ...)'}), h('option', {value: 'pbs', text: 'Proxmox Backup Server (Linux devices)'}));
 if (t) kind.value = t.kind;
 const draw = () => fields.replaceChildren(...FIELDS[kind.value].map(([k, label]) => h('label', {}, label, h('input', {name: k, spellcheck: 'false', value: t && t[k] !== undefined ? String(t[k]) : ''}))));
 kind.addEventListener('change', draw); draw();
 add(f, h('h3', {text: t ? 'Change ' + t.name : 'Add a storage target'}), h('label', {}, 'Name', h('input', {name: 'name', required: true, value: t ? t.name : ''})), h('label', {}, 'Kind', kind), fields,
  h('p', {class: 'fb-note', text: kind.value === 'pbs' || (t && t.kind === 'pbs') ? 'Make the key file on any Linux computer with proxmox-backup-client key create --kdf none file-backup.key and put the whole file in the vault.' :
   'The encryption passphrase can be any long random text; openssl rand -base64 32 makes a good one.'}),
  h('div', {class: 'dx-actions'}, h('button', {type: 'submit', class: 'button', disabled: busy, text: 'Save'}),
   h('button', {type: 'button', class: 'button secondary', text: 'Cancel', onclick: () => { editing = null; render(); }})));
 f.addEventListener('submit', ev => {
  ev.preventDefault();
  const body = {kind: kind.value, name: f.elements.name.value};
  if (t) body.id = t.id;
  for (const [k] of FIELDS[kind.value]) body[k] = f.elements[k].value.trim();
  act('target', body, 'Storage target saved', () => { editing = null; });
 });
 return f;
}

function render() {
 const box = $('hd-fb'); if (!box) return;
 if (!D) { box.replaceChildren(h('p', {class: 'hd-empty', text: 'Loading file backup…'})); return; }
 if (!D.platform) { box.replaceChildren(h('p', {class: 'hd-empty', text: 'File and image backup work with enrolled Windows and Linux agents.'})); return; }
 const kids = [];
 if (msg) kids.push(h('p', {class: 'dx-msg' + (msg.bad ? ' dx-bad' : ''), role: 'status', text: msg.text}));
 kids.push(imageView(), planView(), pointsView(), runsView(), targetsView());
 box.replaceChildren(...kids);
}

function init() {
 if (!mount()) return;
 window.addEventListener('hashchange', () => { if (deviceName() !== host) load(); });
 window.addEventListener('hx-role', () => render());
 document.addEventListener('visibilitychange', () => { if (!document.hidden) load(); });
 setInterval(() => { if (!document.hidden && visible()) load(); }, 60000);
 if (new URLSearchParams(location.search).get('tab') === 'backup') document.querySelector('#device [data-hd-tab="backup"]')?.click();
}
if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init); else init();
})();
