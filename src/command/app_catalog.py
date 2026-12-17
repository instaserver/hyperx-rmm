"""HyperX App Catalog 1.0: keep common third-party applications up to date on their own (Patch Center).

Patch Center already lists third-party application updates (classification "Applications": winget on Windows, Flatpak
and Snap on Linux) and installs only what was approved, in a ring's maintenance window after the ring's delay. Until
now every application update needed an administrator's approval. The catalog adds one rule per application:

  manual  Approve by hand (the default, and what every application had before).
  auto    Update automatically: each new version is approved by the catalog once it has been out for `wait_days`
          (counted from the first time any agent reported it), then installs like any approved update: in the
          device's ring window, after the ring's delay. Nothing installs outside a ring's schedule.
  hold    Keep the installed version: each new version is declined.

The catalog has about 40 well-known applications built in (BUILTIN) and up to MAX_CUSTOM applications an administrator
adds. An update belongs to a catalog application when the package ID the agent reports (winget ID, Flatpak application
ID, Snap name) is one of the application's IDs. Every other application follows the rule of "Other applications"
(key '*'), manual unless an administrator changes it. Rules that approve on their own ('auto') are Administrator only
(hxrbac), like the Software page's automatic policies.

Approvals the catalog makes are recorded with the actor "App catalog · <name>", so they can be told apart from an
administrator's, and are taken back when the rule changes: to unreviewed (manual) or declined (hold).
"""
import json, re, secrets, time

VERSION = '1.0.0'
ACTOR = 'App catalog'
MODES = ('manual', 'auto', 'hold')
OTHER = '*'
MAX_CUSTOM = 200; MAX_IDS = 8; MAX_WAIT = 30; DEFAULT_WAIT = 2
SOURCES = ('winget', 'flatpak', 'snap')
ID = {'winget': re.compile(r'[A-Za-z0-9][A-Za-z0-9._+-]{0,127}\Z'),
      'flatpak': re.compile(r'[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z0-9_-]+){2,}\Z'),
      'snap': re.compile(r'[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?\Z')}
NAME = re.compile(r'[\x20-\x7e]{1,60}\Z'); KEY = re.compile(r'(?:[a-z0-9][a-z0-9-]{0,39}|c-[0-9a-f]{12})\Z')


def _e(key, name, vendor, category, winget=(), flatpak=(), snap=()):
    return dict(key=key, name=name, vendor=vendor, category=category, winget=list(winget), flatpak=list(flatpak), snap=list(snap), builtin=True)


# IDs as published by the winget community source, Flathub and the Snap Store. winget IDs were checked against
# microsoft/winget-pkgs. Applications that update themselves outside any package manager in normal use (Microsoft Edge,
# OneDrive) and the components the agents never touch (Microsoft.Windows*, .NET, PowerShell) are left out on purpose.
BUILTIN = [
    _e('google-chrome', 'Google Chrome', 'Google', 'Browsers', ['Google.Chrome', 'Google.Chrome.EXE'], ['com.google.Chrome']),
    _e('firefox', 'Mozilla Firefox', 'Mozilla', 'Browsers', ['Mozilla.Firefox'], ['org.mozilla.firefox'], ['firefox']),
    _e('firefox-esr', 'Mozilla Firefox ESR', 'Mozilla', 'Browsers', ['Mozilla.Firefox.ESR']),
    _e('brave', 'Brave', 'Brave Software', 'Browsers', ['Brave.Brave'], ['com.brave.Browser'], ['brave']),
    _e('opera', 'Opera', 'Opera', 'Browsers', ['Opera.Opera'], ['com.opera.Opera'], ['opera']),
    _e('chromium', 'Chromium', 'The Chromium Project', 'Browsers', [], ['org.chromium.Chromium'], ['chromium']),
    _e('zoom', 'Zoom Workplace', 'Zoom', 'Communication', ['Zoom.Zoom', 'Zoom.Zoom.EXE'], ['us.zoom.Zoom'], ['zoom-client']),
    _e('slack', 'Slack', 'Slack Technologies', 'Communication', ['SlackTechnologies.Slack'], ['com.slack.Slack'], ['slack']),
    _e('webex', 'Webex', 'Cisco', 'Communication', ['Cisco.Webex']),
    _e('discord', 'Discord', 'Discord', 'Communication', ['Discord.Discord'], ['com.discordapp.Discord'], ['discord']),
    _e('teams', 'Microsoft Teams', 'Microsoft', 'Communication', ['Microsoft.Teams']),
    _e('thunderbird', 'Mozilla Thunderbird', 'Mozilla', 'Communication', ['Mozilla.Thunderbird'], ['org.mozilla.Thunderbird'], ['thunderbird']),
    _e('acrobat-reader', 'Adobe Acrobat Reader', 'Adobe', 'Documents', ['Adobe.Acrobat.Reader.64-bit', 'Adobe.Acrobat.Reader.32-bit']),
    _e('foxit-reader', 'Foxit PDF Reader', 'Foxit', 'Documents', ['Foxit.FoxitReader']),
    _e('libreoffice', 'LibreOffice', 'The Document Foundation', 'Documents', ['TheDocumentFoundation.LibreOffice'], ['org.libreoffice.LibreOffice'], ['libreoffice']),
    _e('notepad-plus-plus', 'Notepad++', 'Notepad++', 'Tools', ['Notepad++.Notepad++']),
    _e('7zip', '7-Zip', 'Igor Pavlov', 'Tools', ['7zip.7zip']),
    _e('winrar', 'WinRAR', 'RARLAB', 'Tools', ['RARLab.WinRAR']),
    _e('greenshot', 'Greenshot', 'Greenshot', 'Tools', ['Greenshot.Greenshot']),
    _e('sharex', 'ShareX', 'ShareX', 'Tools', ['ShareX.ShareX']),
    _e('powertoys', 'Microsoft PowerToys', 'Microsoft', 'Tools', ['Microsoft.PowerToys']),
    _e('paint-net', 'Paint.NET', 'dotPDN', 'Media', ['dotPDN.PaintDotNet']),
    _e('irfanview', 'IrfanView', 'Irfan Skiljan', 'Media', ['IrfanSkiljan.IrfanView']),
    _e('vlc', 'VLC media player', 'VideoLAN', 'Media', ['VideoLAN.VLC'], ['org.videolan.VLC'], ['vlc']),
    _e('gimp', 'GIMP', 'The GIMP Team', 'Media', ['GIMP.GIMP', 'GIMP.GIMP.3'], ['org.gimp.GIMP'], ['gimp']),
    _e('inkscape', 'Inkscape', 'Inkscape', 'Media', ['Inkscape.Inkscape'], ['org.inkscape.Inkscape'], ['inkscape']),
    _e('audacity', 'Audacity', 'Audacity', 'Media', ['Audacity.Audacity'], ['org.audacityteam.Audacity'], ['audacity']),
    _e('obs-studio', 'OBS Studio', 'OBS Project', 'Media', ['OBSProject.OBSStudio'], ['com.obsproject.Studio'], ['obs-studio']),
    _e('keepassxc', 'KeePassXC', 'KeePassXC Team', 'Security', ['KeePassXCTeam.KeePassXC'], ['org.keepassxc.KeePassXC'], ['keepassxc']),
    _e('keepass', 'KeePass', 'Dominik Reichl', 'Security', ['DominikReichl.KeePass']),
    _e('bitwarden', 'Bitwarden', 'Bitwarden', 'Security', ['Bitwarden.Bitwarden'], ['com.bitwarden.desktop'], ['bitwarden']),
    _e('1password', '1Password', 'AgileBits', 'Security', ['AgileBits.1Password'], ['com.onepassword.OnePassword']),
    _e('vscode', 'Visual Studio Code', 'Microsoft', 'Development', ['Microsoft.VisualStudioCode'], ['com.visualstudio.code'], ['code']),
    _e('git', 'Git', 'Git', 'Development', ['Git.Git']),
    _e('putty', 'PuTTY', 'Simon Tatham', 'Development', ['PuTTY.PuTTY']),
    _e('winscp', 'WinSCP', 'Martin Prikryl', 'Development', ['WinSCP.WinSCP']),
    _e('wireshark', 'Wireshark', 'Wireshark Foundation', 'Development', ['WiresharkFoundation.Wireshark'], ['org.wireshark.Wireshark'], ['wireshark']),
    _e('filezilla', 'FileZilla', 'Tim Kosse', 'Development', [], ['org.filezillaproject.Filezilla']),
    _e('temurin-jre-21', 'Eclipse Temurin JRE 21', 'Eclipse Adoptium', 'Runtimes', ['EclipseAdoptium.Temurin.21.JRE']),
    _e('temurin-jre-17', 'Eclipse Temurin JRE 17', 'Eclipse Adoptium', 'Runtimes', ['EclipseAdoptium.Temurin.17.JRE']),
    _e('java-jre', 'Java Runtime Environment', 'Oracle', 'Runtimes', ['Oracle.JavaRuntimeEnvironment']),
    _e('dropbox', 'Dropbox', 'Dropbox', 'Cloud storage', ['Dropbox.Dropbox'], ['com.dropbox.Client']),
    _e('google-drive', 'Google Drive', 'Google', 'Cloud storage', ['Google.GoogleDrive']),
    _e('teamviewer', 'TeamViewer', 'TeamViewer', 'Remote access', ['TeamViewer.TeamViewer']),
    _e('anydesk', 'AnyDesk', 'AnyDesk Software', 'Remote access', ['AnyDesk.AnyDesk'], ['com.anydesk.Anydesk']),
    _e('citrix-workspace', 'Citrix Workspace', 'Citrix', 'Remote access', ['Citrix.Workspace']),
]


class Invalid(ValueError): pass


def need(ok, msg):
    if not ok: raise Invalid(msg)


def setup(c):
    c.executescript('''
CREATE TABLE IF NOT EXISTS app_rules(key TEXT PRIMARY KEY,mode TEXT,wait_days INTEGER,updated REAL,updated_by TEXT);
CREATE TABLE IF NOT EXISTS app_custom(key TEXT PRIMARY KEY,name TEXT,category TEXT,winget TEXT,flatpak TEXT,snap TEXT,created REAL,created_by TEXT);''')


def entries(c):
    """Built-in and custom applications, each with its rule."""
    out = [dict(e) for e in BUILTIN]
    for r in c.execute('SELECT * FROM app_custom ORDER BY name COLLATE NOCASE'):
        out.append(dict(key=r['key'], name=r['name'], vendor='', category=r['category'] or 'Custom', winget=json.loads(r['winget']), flatpak=json.loads(r['flatpak']),
                        snap=json.loads(r['snap']), builtin=False, created=r['created'], created_by=r['created_by']))
    out.append(dict(key=OTHER, name='Other applications', vendor='', category='', winget=[], flatpak=[], snap=[], builtin=True))
    rules = {r['key']: dict(r) for r in c.execute('SELECT * FROM app_rules')}
    for e in out:
        r = rules.get(e['key']) or {}
        e.update(mode=r.get('mode') or 'manual', wait_days=DEFAULT_WAIT if r.get('wait_days') is None else r['wait_days'], updated=r.get('updated'), updated_by=r.get('updated_by'))
    return out


def index(apps):
    """{(source, lower-case package ID): key}."""
    out = {}
    for e in apps:
        for s in SOURCES:
            for i in e.get(s) or []: out.setdefault((s, i.lower()), e['key'])
    return out


def key_of(idx, source, app):
    """The catalog key of an update (source and package ID from the agent), OTHER when no application claims it."""
    return idx.get((source, (app or '').lower()), OTHER) if source else None


def actor_for(e): return f'{ACTOR} · {e["name"]}'


def _ids(v, source):
    if v is None: v = []
    if isinstance(v, str): v = [x.strip() for x in re.split(r'[,\s]+', v) if x.strip()]
    need(isinstance(v, list) and len(v) <= MAX_IDS and all(isinstance(x, str) and ID[source].fullmatch(x) for x in v), f'Invalid {source} IDs (at most {MAX_IDS}, letters, digits and . _ + -)')
    return list(dict.fromkeys(v))


def clean_custom(d, apps, key=None):
    need(isinstance(d, dict), 'Invalid application')
    name = d.get('name'); need(isinstance(name, str) and NAME.fullmatch(name.strip()), 'Name: 1–60 characters'); name = name.strip()
    cat = d.get('category') or 'Custom'; need(isinstance(cat, str) and NAME.fullmatch(cat), 'Category: 1–60 characters')
    out = dict(name=name, category=cat, **{s: _ids(d.get(s), s) for s in SOURCES})
    need(any(out[s] for s in SOURCES), 'Give at least one winget, Flatpak or Snap ID')
    taken = index([e for e in apps if e['key'] != key])
    for s in SOURCES:
        for i in out[s]:
            other = taken.get((s, i.lower()))
            need(other is None, f'{i} already belongs to {next((e["name"] for e in apps if e["key"] == other), other)}')
    need(not any(e['name'].lower() == name.lower() and e['key'] != key for e in apps), 'An application with that name exists')
    return out


def clean_rule(d):
    need(isinstance(d, dict), 'Invalid rule')
    mode = d.get('mode'); need(mode in MODES, 'Invalid rule')
    wait = d.get('wait_days', DEFAULT_WAIT); need(type(wait) is int and 0 <= wait <= MAX_WAIT, f'Wait must be 0–{MAX_WAIT} days')
    return mode, wait


def revert(c, e, ids, mode, actor):
    """Take back the catalog's own approvals of one application when its rule changes. Returns how many."""
    n = 0
    for i in ids:
        a = c.execute('SELECT state,actor FROM approvals WHERE id=?', (i,)).fetchone()
        if not a or not (a['actor'] or '').startswith(ACTOR): continue
        if mode == 'manual': c.execute('DELETE FROM approvals WHERE id=?', (i,))
        elif mode == 'hold' and a['state'] != 'declined': c.execute('UPDATE approvals SET state=?,at=?,actor=? WHERE id=?', ('declined', time.time(), actor_for(e), i))
        else: continue
        n += 1
    return n


def apply(c, now, ids=None):
    """Approve (auto, after the wait) or decline (hold) application updates nobody has decided yet. Returns
    [(entry, state, catalog rows)] for the audit log. ids: only these updates (right after an inventory)."""
    apps = entries(c); by_key = {e['key']: e for e in apps}; idx = index(apps)
    if all(e['mode'] == 'manual' for e in apps): return []
    q = "SELECT id,title,source,app,version,first_seen FROM catalog WHERE source<>'' AND id NOT IN (SELECT id FROM approvals)"
    rows = c.execute(q + (' AND id IN (%s)' % ','.join('?' * len(ids)) if ids else ''), list(ids or [])).fetchall()
    done = {}
    for r in rows:
        e = by_key.get(key_of(idx, r['source'], r['app']))
        if not e or e['mode'] == 'manual': continue
        if e['mode'] == 'auto':
            if (r['first_seen'] or now) + 86400 * e['wait_days'] > now: continue
            state = 'approved'
        else: state = 'declined'
        c.execute('INSERT INTO approvals VALUES(?,?,?,?)', (r['id'], state, now, actor_for(e)))
        done.setdefault((e['key'], state), (e, state, []))[2].append(r)
    return list(done.values())


def decided_by_rule(c, rows):
    """The updates among rows (normalized inventory rows) that a rule will decide, so nobody is asked to approve them."""
    apps = entries(c); by_key = {e['key']: e for e in apps}; idx = index(apps)
    return {u['id'] for u in rows if u.get('source') and (by_key.get(key_of(idx, u['source'], u.get('app'))) or {}).get('mode', 'manual') != 'manual'}


def new_key(): return 'c-' + secrets.token_hex(6)


def view(c, needed, members, rmap, approvals, now):
    """The App catalog tab: every application with its rule and the updates that wait for it.
    needed: {update id: [hosts]}; members: {host: ring}; rmap: {ring: ring dict}; approvals: {id: row}."""
    apps = entries(c); idx = index(apps); by_key = {e['key']: dict(e, updates=[], hosts=set(), unscheduled=set()) for e in apps}
    if needed:
        for r in c.execute('SELECT id,source,app,version,title,first_seen FROM catalog WHERE source<>\'\' AND id IN (%s)' % ','.join('?' * len(needed)), list(needed)):
            e = by_key.get(key_of(idx, r['source'], r['app']))
            if not e: continue
            a = approvals.get(r['id']) or {}
            e['updates'].append(dict(id=r['id'], source=r['source'], app=r['app'], version=r['version'], title=r['title'], hosts=len(needed[r['id']]),
                                     approval=a.get('state') or 'unreviewed', by_rule=(a.get('actor') or '').startswith(ACTOR),
                                     auto_at=(r['first_seen'] or now) + 86400 * e['wait_days'] if e['mode'] == 'auto' and not a else None))
            for h in needed[r['id']]:
                e['hosts'].add(h)
                ring = rmap.get(members.get(h))
                if not ring or not ring['schedule']: e['unscheduled'].add(h)
    out = []
    for e in by_key.values():
        e['hosts'] = sorted(e['hosts']); e['unscheduled'] = sorted(e['unscheduled'])
        out.append(e)
    return dict(version=VERSION, apps=out, modes=MODES, max_wait=MAX_WAIT, max_custom=MAX_CUSTOM)


def api(c, path, d, actor, now, event):
    """Routes app_rule, app_rules, app_custom and app_custom_delete. event(c, actor, host, message) writes the log."""
    apps = entries(c); by_key = {e['key']: e for e in apps}
    if path in ('app_rule', 'app_rules'):
        items = d.get('rules') if path == 'app_rules' else [dict(d.get('rule') or {}, key=d.get('key'))]
        need(isinstance(items, list) and 1 <= len(items) <= len(apps), 'Invalid rules')
        changed = []
        for it in items:
            need(isinstance(it, dict) and it.get('key') in by_key, 'Unknown application')
            e = by_key[it['key']]; mode, wait = clean_rule(it)
            if (mode, wait) == (e['mode'], e['wait_days']): continue
            c.execute('INSERT OR REPLACE INTO app_rules VALUES(?,?,?,?,?)', (e['key'], mode, wait, now, actor))
            taken = 0
            if mode != 'auto' and e['mode'] != mode:
                idx = index(apps)
                ids = [r['id'] for r in c.execute("SELECT id,source,app FROM catalog WHERE source<>''") if key_of(idx, r['source'], r['app']) == e['key']]
                taken = revert(c, e, ids, mode, actor)
            changed.append(f'{e["name"]}: ' + {'manual': 'approve by hand', 'auto': f'update automatically after {wait} day(s)', 'hold': 'keep the installed version'}[mode] +
                           (f' ({taken} approval(s) by the catalog taken back)' if taken else ''))
        if changed: event(c, actor, None, 'App catalog: ' + '; '.join(changed))
        return dict(ok=True, changed=len(changed))
    if path == 'app_custom':
        key = d.get('key')
        need(key is None or isinstance(key, str) and KEY.fullmatch(key) and key in by_key and not by_key[key]['builtin'], 'Only applications you added can be changed')
        a = clean_custom(d.get('app'), apps, key)
        if key is None:
            need(c.execute('SELECT count(*) FROM app_custom').fetchone()[0] < MAX_CUSTOM, f'At most {MAX_CUSTOM} applications of your own')
            key = new_key()
            c.execute('INSERT INTO app_custom VALUES(?,?,?,?,?,?,?,?)', (key, a['name'], a['category'], json.dumps(a['winget']), json.dumps(a['flatpak']), json.dumps(a['snap']), now, actor))
        else:
            c.execute('UPDATE app_custom SET name=?,category=?,winget=?,flatpak=?,snap=? WHERE key=?', (a['name'], a['category'], json.dumps(a['winget']), json.dumps(a['flatpak']), json.dumps(a['snap']), key))
        event(c, actor, None, f'App catalog: "{a["name"]}" saved (' + ', '.join(f'{s} {" ".join(a[s])}' for s in SOURCES if a[s]) + ')')
        return dict(ok=True, key=key)
    if path == 'app_custom_delete':
        key = d.get('key'); need(isinstance(key, str) and key in by_key and not by_key[key]['builtin'], 'Only applications you added can be deleted')
        e = by_key[key]
        idx = index(apps)
        ids = [r['id'] for r in c.execute("SELECT id,source,app FROM catalog WHERE source<>''") if key_of(idx, r['source'], r['app']) == key]
        taken = revert(c, e, ids, 'manual', actor)
        c.execute('DELETE FROM app_custom WHERE key=?', (key,)); c.execute('DELETE FROM app_rules WHERE key=?', (key,))
        event(c, actor, None, f'App catalog: "{e["name"]}" deleted' + (f' ({taken} approval(s) by the catalog taken back)' if taken else ''))
        return dict(ok=True)
    raise Invalid('Unknown route')
