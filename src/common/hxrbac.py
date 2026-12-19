#!/usr/bin/env python3
"""HX RMM roles and permissions: who may change what, on which devices.

Built-in roles
  admin    Administrator: every permission, on every device. Manages users, roles and sign-in.
  viewer   Read-only: sees every page, changes nothing.
Custom roles (made on Users > Roles) hold a set of permissions from PERMISSIONS and, optionally, a device scope: a
list of device groups. A role with a scope may only act on devices in those groups, and holds device permissions
only (a server-wide permission such as Settings would reach past its scope).

A custom role may also be limited to clients (hxclients, HX CLIENTS 1.0): its people see only those clients' devices
on every page, and may act only on them. Like a group scope, a client limit allows device permissions only.

Four-eyes approval: a role may name permissions from APPROVABLE whose actions need a second person's approval (the
Administrator role too, through admin_approval). The request waits in hxapprovals until someone else with the same
permission on the same devices approves it; then the requester repeats the action and it runs once.

Every service checks a changing request with one call, before it reads or acts on anything:

    import hxrbac
    refusal = hxrbac.gate(session, 'command', path, body)      # body: the parsed JSON object, or None
    if refusal: reply(refusal.status, {'error': refusal.message})

and a single permission (a page that only wants to show or hide a button) with

    hxrbac.can(session, 'scripts', ['FS01'])

Role definitions live in /var/lib/hxrmm/identity/roles.json (written by the identity service, readable by the
services in group hxops-session) and are read on every check, so a changed or deleted role takes effect at once.
Unknown roles, permissions and routes fail closed.
"""
import json, os, pathlib, re, time

ROLES_FILE = pathlib.Path(os.environ.get('HX_ROLES_FILE', '/var/lib/hxrmm/identity/roles.json'))
BUILTIN = {'admin': 'Administrator', 'viewer': 'Read-only'}
ROLE_ID = re.compile(r'c[0-9a-f]{8}\Z')
MAX_ROLES = 50

# key: (label, kind, description). kind 'device' acts on devices and can be scoped; 'server' is server-wide.
PERMISSIONS = {
    'remote': ('Remote access', 'device', 'Open remote desktop, PowerShell and SSH sessions, and transfer files'),
    'scripts': ('Run scripts', 'device', 'Run Script Library scripts and patching steps on devices'),
    # HX DEVICE TOOLS 1.0.0: the device page's Tools tab (files, services, processes, event logs, registry, tasks)
    'tools': ('Remote tools', 'device', 'Browse files, services, processes, event logs, the registry and scheduled tasks on devices'),
    'tools.change': ('Change with remote tools', 'device', 'Download, upload, rename and delete files, start and stop services, end processes, edit the registry and run, switch or add scheduled tasks'),
    # HX ENDPOINT SECURITY 1.0.0: antivirus actions and disk encryption recovery keys (src/remote/endpoint_security.py)
    'security': ('Antivirus and encryption', 'device', 'See live antivirus and disk encryption details of devices and which recovery keys are stored'),
    'security.manage': ('Antivirus and encryption actions', 'device', 'Start antivirus scans, update signatures, turn real-time protection on, remove threats, store and rotate recovery keys'),
    'security.keys': ('Show recovery keys', 'device', 'Reveal stored BitLocker, FileVault and LUKS recovery keys (each one is written to the audit log first)'),
    # HX ANTIVIRUS 1.0: HX Anti-Virus, the agent's own protection engine (src/command/antivirus.py, hxav)
    'av': ('HX Anti-Virus', 'device', 'See HX Anti-Virus detections, quarantined files and device protection, and ask a device for its live state'),
    'av.respond': ('Anti-Virus response', 'device', 'Scan devices, quarantine, restore and delete detected files, end processes, isolate devices from the network and release them, and work detections'),
    'av.manage': ('Manage HX Anti-Virus', 'server', 'Turn HX Anti-Virus on, change its policy, custom hashes and rules, and the allow list'),
    # HX SSL AUTOMATION 1.0.0: Certificate Management (src/remote/certificates.py)
    'certs': ('Certificates', 'server', 'See Certificate Management: managed certificates, expiry, discovered certificates and SSL scans'),
    'certs.manage': ('Manage certificates', 'server', 'Request, renew, import, revoke certificates; ACME accounts, DNS providers, the internal CA, SSL scans and settings'),
    'certs.deploy': ('Install certificates', 'device', 'Install certificates on devices (web servers, IIS, Remote Desktop, certificate stores), discover certificates on them and trust the internal CA there'),
    'certs.keys': ('Export private keys', 'server', 'Download certificates with their private keys (PEM or PFX); each export is written to the audit log first'),
    # HX LOCAL ADMIN PASSWORDS 1.0.0: local administrator password rotation (src/remote/local_admin.py, hxlaps)
    'laps': ('Local admin passwords', 'device', 'See which devices have a managed local administrator password, for which account, and when it changes'),
    'laps.rotate': ('Change local admin passwords', 'device', 'Give a device a new local administrator password now'),
    'laps.reveal': ('Show local admin passwords', 'device', 'Reveal a stored local administrator password (each one is written to the audit log first)'),
    'commands': ('Device commands', 'device', 'Run Command actions: diagnostics, inventories, service and process control, agent updates, patch scans'),
    'patch.install': ('Install patches', 'device', 'Start and cancel patch installations'),
    'software.deploy': ('Deploy software', 'device', 'Install and remove library packages on devices and fix app policy violations'),
    'helpdesk': ('Help requests', 'device', 'Reply to, take, close and open tickets for help requests sent from the HX Help app'),
    'restart': ('Restart devices', 'device', 'Restart devices from Patch Center'),
    # HX PSA 1.0: a device permission so that a role limited to clients can work its own clients' tickets; hxpsa checks
    # the ticket's client and device against the role (the request names a ticket, not devices).
    'tickets': ('Tickets and time', 'device', 'Open and work tickets, change their status and log time'),
    # HX IT DOCS 1.0: device permissions so that a role limited to clients works its own clients' documentation and
    # passwords; hxitdocs checks each item's client (and device) against the role (the request names an item).
    'itdocs': ('IT documentation', 'device', 'Write knowledge base articles, client documents and checklists, and work through checklists'),
    'passwords': ('Reveal passwords', 'device', 'Show and copy passwords kept in IT documentation (every reveal is audited)'),
    'passwords.edit': ('Manage passwords', 'device', 'Add, change and delete passwords kept in IT documentation'),
    'backup': ('File backup', 'device', 'Back up files and images now, restore files to devices, download recovery kits and test storage from them (HX FILE BACKUP 1.0)'),
    'patch.approve': ('Approve patches', 'server', 'Approve or decline updates, edit rings, assign devices to rings'),
    'scripts.edit': ('Edit scripts', 'server', 'Add, change and delete Script Library scripts, device lists and patching actions (scripts that use vault secrets: Administrators only)'),
    'software.edit': ('Edit software library', 'server', 'Add, change and delete library packages and report-only app policies (automatic enforcement: Administrators only)'),
    'devices': ('Device groups and docs', 'server', 'Edit device groups, tags, custom fields and device documentation'),
    'proxmox': ('Proxmox', 'server', 'Proxmox snapshots, backups, guest agents and node maintenance'),
    'proxmox.manage': ('Proxmox changes', 'server', 'Create and destroy ZFS pools, create and delete VLAN networks (SDN) and set up the Proxmox management token'),
    'settings': ('Settings', 'server', 'Integrations, notifications, probes, alerts, policies and maintenance windows, backups, enrollment, networks and HX RMM updates'),
}
APPROVABLE = ('scripts', 'commands', 'patch.install', 'restart', 'backup', 'software.deploy', 'proxmox.manage', 'tools.change',
              'security.manage', 'security.keys', 'passwords', 'certs.manage', 'certs.deploy', 'certs.keys', 'laps.rotate', 'laps.reveal',
              'av.respond', 'av.manage')
# Stopping something that is already running (cancel a run) only takes the permission, on any device: it never starts
# anything, and the request names a run, not devices.
STOP = ('stop',)
PROXMOX_MANAGE = ('manage_setup', 'manage_forget', 'zfs_create', 'zfs_destroy', 'vlan_create', 'vlan_delete')
ADMIN_ONLY = 'Only an Administrator can manage users, roles and sign-in settings'


class Refusal:
    """Why a request may not run. status 403: not allowed; 409: waiting for a second person's approval."""
    def __init__(self, status, message, approval=None):
        self.status, self.message, self.approval = status, message, approval

    def __bool__(self):
        return True

    def json(self):
        return {'error': self.message, **({'approval': self.approval} if self.approval else {})}

    def __repr__(self):
        return 'Refusal(%d, %r)' % (self.status, self.message)


# ---- role definitions ----------------------------------------------------------------------------------------------

def empty():
    return {'roles': {}, 'admin_approval': []}


def load(path=None):
    """The saved roles: {'roles': {id: role}, 'admin_approval': [...]}. A missing file means no custom roles; an
    unreadable one raises (callers fail closed)."""
    p = pathlib.Path(path or ROLES_FILE)
    try:
        d = json.loads(p.read_text())
    except FileNotFoundError:
        return empty()
    if not isinstance(d, dict) or not isinstance(d.get('roles'), dict):
        raise ValueError('roles.json is damaged')
    d.setdefault('admin_approval', [])
    return d


def _label(v, n, what):
    if not isinstance(v, str):
        raise ValueError(what + ' must be text')
    v = ' '.join(v.split())
    if not v or len(v) > n or not v.isprintable():
        raise ValueError(what + ' is required and may have at most %d characters' % n)
    return v


def validate(d, roles, rid=None, group_ids=None, client_ids=None):
    """A role from the Roles form. group_ids, client_ids: the device group and client ids that exist (None skips
    that check)."""
    if not isinstance(d, dict):
        raise ValueError('Invalid role')
    name = _label(d.get('name'), 40, 'Role name')
    if name.lower() in (x.lower() for x in BUILTIN.values()) or any(
            k != rid and r['name'].lower() == name.lower() for k, r in roles.items()):
        raise ValueError('A role with that name exists')
    desc = d.get('description') or ''
    desc = _label(desc, 200, 'Description') if desc.strip() else ''
    perms = d.get('permissions')
    if not isinstance(perms, list) or any(p not in PERMISSIONS for p in perms):
        raise ValueError('Unknown permission')
    perms = [p for p in PERMISSIONS if p in perms]
    groups = d.get('groups')
    if groups in (None, 'all'):
        groups = None
    else:
        if not isinstance(groups, list) or not 1 <= len(groups) <= 50 or any(type(g) is not int for g in groups):
            raise ValueError('Choose all devices, or 1 to 50 device groups')
        if group_ids is not None and any(g not in group_ids for g in groups):
            raise ValueError('Unknown device group')
        groups = sorted(set(groups))
        wide = [PERMISSIONS[p][0] for p in perms if PERMISSIONS[p][1] != 'device']
        if wide:
            raise ValueError('A role limited to device groups can only hold device permissions; remove: ' + ', '.join(wide))
    clients = d.get('clients')
    if clients in (None, 'all'):
        clients = None
    else:
        if not isinstance(clients, list) or not 1 <= len(clients) <= 100 or any(type(c) is not int for c in clients):
            raise ValueError('Choose all clients, or 1 to 100 clients')
        if client_ids is not None and any(c not in client_ids for c in clients):
            raise ValueError('Unknown client')
        clients = sorted(set(clients))
        wide = [PERMISSIONS[p][0] for p in perms if PERMISSIONS[p][1] != 'device']
        if wide:
            raise ValueError('A role limited to clients can only hold device permissions; remove: ' + ', '.join(wide))
    approval = d.get('approval') or []
    if not isinstance(approval, list) or any(p not in APPROVABLE for p in approval):
        raise ValueError('Four-eyes approval is available for: ' + ', '.join(PERMISSIONS[p][0] for p in APPROVABLE))
    approval = [p for p in APPROVABLE if p in approval and p in perms]
    return {'name': name, 'description': desc, 'permissions': perms, 'groups': groups, 'clients': clients, 'approval': approval}


def new_id(roles):
    import secrets
    while True:
        rid = 'c' + secrets.token_hex(4)
        if rid not in roles:
            return rid


def names(d=None):
    """Every role a user can hold: {id: name}, built-in first."""
    try:
        d = d or load()
    except (OSError, ValueError):
        d = empty()
    return {**BUILTIN, **{k: v['name'] for k, v in sorted(d['roles'].items(), key=lambda x: x[1]['name'].lower())}}


def known(role, d=None):
    return role in BUILTIN or (isinstance(role, str) and ROLE_ID.fullmatch(role) is not None and role in names(d))


def best(roles, d=None):
    """The role a directory user gets from the groups they are in: Administrator, else the first custom role that
    still exists (in mapping order), else Read-only."""
    roles = [r for r in roles if known(r, d)]
    if 'admin' in roles:
        return 'admin'
    custom = [r for r in roles if r not in BUILTIN]
    return custom[0] if custom else ('viewer' if 'viewer' in roles else None)


def describe(rid, d=None):
    """A role for the Roles page: permissions, scope and four-eyes in one object."""
    d = d or load()
    if rid == 'admin':
        return {'id': 'admin', 'name': BUILTIN['admin'], 'builtin': True, 'permissions': list(PERMISSIONS), 'groups': None, 'clients': None,
                'approval': [p for p in APPROVABLE if p in d.get('admin_approval', [])], 'description': 'Everything, on every device'}
    if rid == 'viewer':
        return {'id': 'viewer', 'name': BUILTIN['viewer'], 'builtin': True, 'permissions': [], 'groups': None, 'clients': None, 'approval': [],
                'description': 'Sees every page, changes nothing'}
    r = d['roles'][rid]
    return dict({'clients': None}, **r, id=rid, builtin=False)


# ---- checks --------------------------------------------------------------------------------------------------------

def role_of(session, d=None):
    """The effective role of a session: {'id', 'name', 'permissions': set, 'groups': None|[ids], 'clients': None|[ids],
    'approval': set}. Anything unknown or unreadable is Read-only; a custom role that cannot be read sees no client."""
    none = {'id': 'viewer', 'name': BUILTIN['viewer'], 'permissions': set(), 'groups': None, 'clients': None, 'approval': set()}
    if not isinstance(session, dict):
        return none
    role = session.get('role', 'admin')   # sessions from before roles are Administrator sessions
    try:
        if role == 'admin':
            d = d or load()
            return {'id': 'admin', 'name': BUILTIN['admin'], 'permissions': set(PERMISSIONS), 'groups': None, 'clients': None,
                    'approval': {p for p in d.get('admin_approval', []) if p in APPROVABLE}}
        if role == 'custom':
            d = d or load()
            r = d['roles'].get(session.get('role_id'))
            if isinstance(r, dict):
                perms = {p for p in r.get('permissions', []) if p in PERMISSIONS}
                groups = r.get('groups')
                clients = r.get('clients')
                if clients is not None and (not isinstance(clients, list) or any(type(c) is not int for c in clients)):
                    clients = []   # a damaged client limit sees nothing
                if groups is not None or clients is not None:
                    perms = {p for p in perms if PERMISSIONS[p][1] == 'device'}
                return {'id': session.get('role_id'), 'name': r.get('name', ''), 'permissions': perms, 'groups': groups, 'clients': clients,
                        'approval': {p for p in r.get('approval', []) if p in perms and p in APPROVABLE}}
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        if role == 'custom':
            return dict(none, clients=[])
    return none


def is_admin(session):
    return isinstance(session, dict) and session.get('role', 'admin') == 'admin'


def read_only(session):
    """True when the session may change nothing at all."""
    return not role_of(session)['permissions']


def scope_hosts(groups, resolve=None):
    """Device names in the given groups (upper case)."""
    if resolve is None:
        import hxgroups
        devs = hxgroups.devices()
        resolve = lambda g: hxgroups.resolve(g, devs)
    out = set()
    for g in groups:
        try:
            out.update(h.upper() for h in resolve(g))
        except ValueError:   # a deleted group grants nothing
            pass
    return out


def client_hosts(clients):
    """Device names in the given clients (upper case)."""
    import hxclients
    return hxclients.hosts_of(clients)


def in_scope(role, hosts, resolve=None, clients=None):
    """True when every host is inside the role's device scope (its groups and its clients). A scoped role needs
    named hosts."""
    if (role['groups'] is None and role.get('clients') is None) or hosts == STOP:
        return True
    hosts = [h.upper() for h in hosts or () if isinstance(h, str)]
    if not hosts:
        return False
    try:
        if role['groups'] is not None:
            allowed = scope_hosts(role['groups'], resolve)
            if not all(h in allowed for h in hosts):
                return False
        if role.get('clients') is not None:
            allowed = (clients or client_hosts)(role['clients'])
            if not all(h in allowed for h in hosts):
                return False
    except Exception:   # the groups or clients store cannot be read: fail closed
        return False
    return True


def can(session, perm, hosts=None, resolve=None, d=None):
    """True when the session holds perm (for these hosts). Does not look at four-eyes approval."""
    if perm not in PERMISSIONS:
        return False
    role = role_of(session, d)
    if perm not in role['permissions']:
        return False
    if PERMISSIONS[perm][1] == 'device':
        return in_scope(role, hosts, resolve)
    return True


def needs_approval(session, perm, d=None):
    return perm in role_of(session, d)['approval']


# ---- which permission a request needs ------------------------------------------------------------------------------

def _hosts(body, *keys):
    out = []
    if isinstance(body, dict):
        for k in keys:
            v = body.get(k)
            if isinstance(v, str) and v:
                out.append(v)
            elif isinstance(v, list):
                out += [x for x in v if isinstance(x, str)]
    return out


# Command fixed actions: everything is a device command.
COMMAND_SETTINGS = ('api/enable', 'api/disable', 'api/enrollment/enable', 'api/enrollment/disable', 'api/enrollment/msi', 'api/compliance/endpoints')
PATCH = {'approve': 'patch.approve', 'settings': 'patch.approve', 'ring': 'patch.approve', 'ring_delete': 'patch.approve',
         'assign': 'patch.approve',
         # A patching action runs Script Library scripts on its devices before and after the restart: defining one is
         # editing what runs, so it needs Edit scripts (HX SECURITY REVIEW 1.2.0), not only Approve patches.
         'action': 'scripts.edit', 'action_delete': 'scripts.edit',
         'scan': 'commands', 'install': 'patch.install', 'cancel': 'patch.install', 'reboot': 'restart',
         'action_test': 'scripts', 'action_retry': 'scripts', 'action_resolve': 'scripts',
         # HX APP CATALOG 1.0: application rules. A rule that approves updates by itself ("Update automatically") is
         # Administrator only, like the Software page's automatic policies (see patch_auto_rule).
         'app_rule': 'patch.approve', 'app_rules': 'patch.approve', 'app_custom': 'patch.approve', 'app_custom_delete': 'patch.approve'}


def patch_auto_rule(op, body):
    """Does this App catalog request turn on, or keep, a rule that approves application updates on its own?"""
    if op not in ('app_rule', 'app_rules'):
        return False
    rules = body.get('rules') if op == 'app_rules' else [body.get('rule')]
    return isinstance(rules, list) and any(isinstance(r, dict) and r.get('mode') == 'auto' for r in rules)
# HX DEVICE TOOLS 1.0.0 (src/remote/device_tools.py): the actions that only look at a device.
TOOLS = ('files', 'services', 'processes', 'events', 'registry', 'tasks')
TOOLS_LOOK = ('list',)   # a download reads any file as root or SYSTEM (keys, /etc/shadow): Change with remote tools
# HX ENDPOINT SECURITY 1.0.0 (src/remote/endpoint_security.py). keys/list names no device: the route itself leaves out
# the devices the role may not see.
SECURITY = {'status': 'security', 'action': 'security.manage', 'keys/list': 'security', 'keys/add': 'security.manage',
            'keys/reveal': 'security.keys'}
# HX SSL AUTOMATION 1.0.0 (src/remote/certificates.py). Routes that name a device carry it as "host" (targets/add,
# targets/deploy, discover, trust) or "hosts" (certs/deploy: every device in the certificate's list); the route checks
# that the named device is the right one. Deleting a certificate or the internal CA is Administrator-only. A Windows
# Server CA (adcs/*) is set up with Manage certificates, like ACME accounts: its device only submits requests to the CA.
CERTS_DEVICE = ('targets/add', 'targets/deploy', 'discover', 'trust', 'certs/deploy')
CERTS = {'certs/create': 'certs.manage', 'certs/update': 'certs.manage', 'certs/issue': 'certs.manage', 'certs/continue': 'certs.manage',
         'certs/import': 'certs.manage', 'certs/complete': 'certs.manage', 'certs/revoke': 'certs.manage', 'certs/export': 'certs.keys',
         'targets/delete': 'certs.manage', 'scan': 'certs.manage', 'endpoints/add': 'certs.manage', 'endpoints/delete': 'certs.manage',
         'inventory/delete': 'certs.manage', 'accounts/add': 'certs.manage', 'accounts/delete': 'certs.manage', 'dns/add': 'certs.manage',
         'dns/test': 'certs.manage', 'dns/delete': 'certs.manage', 'ca/create': 'certs.manage', 'settings': 'certs.manage',
         'adcs/find': 'certs.manage', 'adcs/add': 'certs.manage', 'adcs/test': 'certs.manage', 'adcs/delete': 'certs.manage',
         **{k: 'certs.deploy' for k in CERTS_DEVICE}}
# HX LOCAL ADMIN PASSWORDS 1.0.0 (src/remote/local_admin.py). list names no device: the route itself leaves out the
# devices the role may not see. The policy and deleting an earlier password are Administrator-only.
LAPS = {'status': 'laps', 'list': 'laps', 'rotate': 'laps.rotate', 'reveal': 'laps.reveal'}
# HX SOFTWARE 1.0: the Software page. A policy with automatic enforcement removes and installs software by itself:
# Administrators only, like other things that act on devices alone.
SOFTWARE = {'package': 'software.edit', 'package_delete': 'software.edit', 'policy': 'software.edit', 'policy_delete': 'software.edit',
            'deploy': 'software.deploy', 'fix': 'software.deploy', 'cancel': 'software.deploy'}
# HX ANTIVIRUS 1.0 (src/command/antivirus.py): response actions name one device ("host"); detection work too. Hash feeds
# may carry an API key: Administrators only.
AV_RESPOND = ('scan', 'respond', 'isolate', 'update', 'resolve', 'reopen', 'false_positive', 'take', 'note')
AV_MANAGE = ('policy', 'hash_add', 'hash_delete', 'allow_add', 'allow_delete', 'rule_save', 'rule_delete', 'rule_switch', 'feeds_refresh')
AV_ADMIN = ('feeds',)
SCRIPTS = {'script': 'scripts.edit', 'script/delete': 'scripts.edit', 'group': 'scripts.edit', 'group/delete': 'scripts.edit',
           'script/restore': 'scripts.edit', 'starter/import': 'scripts.edit',   # HX SCRIPT LIBRARY 1.1.0: versions, starter scripts
           'run': 'scripts', 'run/cancel': 'scripts'}


# API approval requests run as the person who approves them: deciding one needs the permission of the action itself,
# for the request's devices. Tokens and webhooks hand out access and secrets: Administrators only.
API_REQUEST = {'patch.approve': 'patch.approve', 'patch.install': 'patch.install', 'patch.reboot': 'restart'}


def api_access_permission(op, body):
    if op != 'api/decide':
        return 'admin', []
    try:
        import hxapi
        r = hxapi.get_request(body.get('id'))
    except Exception:
        return 'settings', []
    perm = API_REQUEST.get(r['kind'], 'settings')
    return perm, (list(r['hosts']) if PERMISSIONS[perm][1] == 'device' else [])


def classify(service, path, body=None, query=None):
    """(permission, hosts) for a changing request. Unknown routes need 'settings' (server-wide, Administrator-like);
    identity routes return ('admin', []) for Administrator-only pages. query: URL parameters (Remote sockets)."""
    path = (path or '').split('?', 1)[0]
    body = body if isinstance(body, dict) else {}
    if service == 'command':
        sub = path.split('/updates/command/', 1)[-1] if '/updates/command/' in path else path.lstrip('/')
        if sub.startswith('patches/api/'):
            op = sub[len('patches/api/'):]
            perm = PATCH.get(op, 'settings')
            if patch_auto_rule(op, body):
                return 'admin', []
            if op == 'cancel':
                return perm, STOP
            return perm, (_hosts(body, 'host', 'hosts') if PERMISSIONS[perm][1] == 'device' else [])
        if sub.startswith('software/api/'):
            op = sub[len('software/api/'):]
            perm = SOFTWARE.get(op, 'settings')
            if op == 'policy' and isinstance(body.get('policy'), dict) and body['policy'].get('enforce') == 'auto':
                return 'admin', []
            if op == 'cancel':
                return perm, STOP
            return perm, (_hosts(body, 'hosts') if PERMISSIONS[perm][1] == 'device' else [])
        if sub.startswith('maintenance/'):
            return 'proxmox', []
        if sub == 'integrations/api/docker/container':   # HX INTEGRATIONS 1.2: restart, start or stop one container
            return 'commands', _hosts(body, 'host')
        if sub.startswith('integrations/'):
            return 'settings', []
        if sub.startswith('ha/'):   # High availability: fallback servers and agent relays are server-wide settings
            return 'settings', []
        if sub.startswith('api-access/'):   # HX API ACCESS 1.0.0
            return api_access_permission(sub[len('api-access/'):], body)
        if sub.startswith('file-backup/api/'):   # HX FILE BACKUP 1.0: storage targets and plans are server-wide settings
            op = sub[len('file-backup/api/'):]
            if op == 'cancel':
                return 'backup', STOP
            if op == 'restore':   # "to": restore onto another device; needs the permission on both
                return 'backup', _hosts(body, 'host', 'to')
            if op in ('run', 'test', 'image_run', 'image_test', 'image_kit'):   # HX IMAGE BACKUP 1.0
                return 'backup', _hosts(body, 'host')
            return 'settings', []
        if sub.startswith('av/'):   # HX ANTIVIRUS 1.0: one route; the action decides (src/command/antivirus.py)
            act = body.get('action')
            if act in AV_ADMIN:
                return 'admin', []
            rule = body.get('rule') if isinstance(body.get('rule'), dict) else {}
            if act == 'rule_save' and rule.get('kind') == 'behavior' and rule.get('kill') is not False:
                return 'admin', []   # a rule that ends processes on every device: Administrators only
            if act in AV_MANAGE:
                return 'av.manage', []
            if act in AV_RESPOND:
                return 'av.respond', _hosts(body, 'host')
            if act == 'live':
                return 'av', _hosts(body, 'host')
            return 'settings', []
        if sub in ('api/run', 'api/bulk', 'api/wake'):   # api/wake: Wake-on-LAN for the device named in the body
            return 'commands', _hosts(body, 'host', 'hosts')
        if sub == 'api/ack':
            return 'commands', STOP
        return 'settings', []
    if service == 'remote':
        if path.endswith('/ws'):
            return 'remote', _hosts(query or {}, 'host')
        if '/recordings/' in path:   # session recordings show screens and terminal output: Administrator-only
            return 'admin', []
        if '/tools/api/' in path:   # HX DEVICE TOOLS 1.0.0: looking needs Remote tools, everything else Change with remote tools
            tool, _, sub = path.split('/tools/api/', 1)[1].partition('/')
            action = sub or body.get('action')
            return ('tools' if tool in TOOLS and action in TOOLS_LOOK else 'tools.change'), _hosts(body, 'host')
        if '/security/api/' in path:   # HX ENDPOINT SECURITY 1.0.0: deleting a stored recovery key is Administrator-only
            op = path.split('/security/api/', 1)[1]
            perm = SECURITY.get(op, 'admin')
            if perm == 'admin':
                return 'admin', []
            return perm, (STOP if op == 'keys/list' else _hosts(body, 'host'))
        if '/certs/api/' in path:   # HX SSL AUTOMATION 1.0.0
            op = path.split('/certs/api/', 1)[1]
            perm = CERTS.get(op, 'admin')
            if perm == 'admin':
                return 'admin', []
            return perm, (_hosts(body, 'host', 'hosts') if perm == 'certs.deploy' else [])
        if '/laps/api/' in path:   # HX LOCAL ADMIN PASSWORDS 1.0.0
            op = path.split('/laps/api/', 1)[1]
            perm = LAPS.get(op, 'admin')
            if perm == 'admin':
                return 'admin', []
            return perm, (STOP if op == 'list' else _hosts(body, 'host'))
        if '/scripts/api/' in path:
            op = path.split('/scripts/api/', 1)[1]
            if op in ('vault', 'vault/delete'):   # the secrets vault is Administrator-only
                return 'admin', []
            perm = SCRIPTS.get(op, 'settings')
            if op == 'run/cancel':
                return perm, STOP
            return perm, (_hosts(body, 'hosts') if perm == 'scripts' else [])
        return 'settings', []
    if service == 'ops':
        if path.startswith('/api/clients'):   # clients and sites decide who sees which devices: Administrators only
            return 'admin', []
        if path.startswith('/api/portal'):   # HX PORTAL 1.0: client portal accounts reach outside the console: Administrators only
            return 'admin', []
        if path.startswith('/api/groups') or path.startswith('/api/docs'):   # device groups; device documentation
            return 'devices', []
        if path.startswith('/api/lifecycle'):   # asset lifecycle: records like device documentation; its settings are server-wide
            return ('settings' if body.get('action') == 'settings_save' else 'devices'), []
        if path.startswith('/api/proxmox'):   # ZFS, VLAN (SDN) and management-token changes: Proxmox changes (approvable)
            return ('proxmox.manage' if body.get('action') in PROXMOX_MANAGE else 'proxmox'), []
        if path.startswith('/api/automation'):   # workflows act on devices by themselves: Settings, like other server-wide setup
            # HX SECURITY REVIEW 1.5.0: auto-fix playbooks run Script Library scripts and restart services on devices
            # with no other check, so writing one, turning auto-fix on and approving a playbook run are Administrator
            # only (like a software policy with automatic enforcement).
            act = body.get('action')
            if act in ('playbook_save', 'autofix_switch'):
                return 'admin', []
            if act == 'approval_approve':
                try:
                    import hxautomation
                    kind = hxautomation.approval_kind(body.get('id'))
                except Exception:
                    kind = None
                if kind != 'script' and kind != 'patch' and kind != 'snapshot':
                    return 'admin', []
            return 'settings', []
        if path.startswith('/api/incidents'):    # acknowledging a device's incident: Device commands on that device
            import hxcorrelate
            dev = hxcorrelate.device(body.get('key', '')) if isinstance(body, dict) else None
            return ('commands', [dev]) if dev else ('settings', [])
        if path.startswith('/api/reports'):   # report schedules e-mail data about every device: Settings, like notifications
            return 'settings', []
        if path.startswith('/api/psa'):   # HX PSA 1.0: SLA plans, rates and billing settings are server-wide
            import hxpsa
            if body.get('action') in hxpsa.SETTINGS_ACTIONS:
                return 'settings', []
            return 'tickets', STOP
        if path.startswith('/api/itdocs'):   # HX IT DOCS 1.0: hxitdocs checks the item's client and device against the role
            import hxitdocs
            act = body.get('action') if isinstance(body, dict) else None
            if act in hxitdocs.REVEAL_ACTIONS:
                return 'passwords', STOP
            if act in hxitdocs.PASSWORD_ACTIONS:
                return 'passwords.edit', STOP
            return 'itdocs', STOP
        if path.startswith('/api/help'):   # HX HELP 1.0.0: answering a request acts on its device; the app's settings are server-wide
            if body.get('action') == 'settings':
                return 'settings', []
            try:
                import hxhelp
                h = hxhelp.request_host(body.get('id'))
            except Exception:
                h = None
            return 'helpdesk', [h] if h else []
        if path.startswith('/api/policies'):   # policies and maintenance windows change alerting for many devices: Settings
            return 'settings', []
        if path.startswith('/api/onboarding'):   # HX ONBOARDING 1.0: the getting-started checklist is server-wide setup: Settings
            return 'settings', []
        return 'settings', []
    if service == 'identity':
        return 'admin', []
    # HX RMM LICENSE 1.0: which license this server runs under is the Administrator's; refreshing it, the improvement
    # program and feedback are Settings.
    if service == 'update-center' and path == '/updates/api/license' and body.get('action') in ('activate', 'trial', 'deactivate', 'offline'):
        return 'admin', []
    return 'settings', []


def gate(session, service, path, body=None, query=None, client='', resolve=None, approvals=None):
    """None when the request may run now; otherwise a Refusal. When the session's role needs four-eyes approval for
    this permission, an approved request for exactly this body is used up (and the request runs), or a new approval
    request is filed and a 409 Refusal says so."""
    if not isinstance(session, dict) or not session.get('user'):
        return Refusal(401, 'Sign in to HX RMM')
    perm, hosts = classify(service, path, body, query)
    try:
        d = load()
    except (OSError, ValueError):
        return Refusal(403, 'Roles cannot be read right now; ask an administrator to check the identity service')
    if perm == 'admin':
        return None if is_admin(session) else Refusal(403, ADMIN_ONLY)
    role = role_of(session, d)
    if not role['permissions']:
        return Refusal(403, 'Read-only access: ask an HX RMM administrator to make this change')
    if not can(session, perm, hosts, resolve, d):
        label = PERMISSIONS[perm][0]
        if perm in role['permissions']:
            return Refusal(403, 'Your role (%s) may use %s only on its %s%s' % (
                role['name'], label, 'clients\' devices' if role.get('clients') is not None and role['groups'] is None else 'device groups',
                '' if hosts else '; choose the devices explicitly'))
        return Refusal(403, 'Your role (%s) does not include %s. Ask an HX RMM administrator.' % (role['name'], label))
    if perm not in role['approval']:
        return None
    if approvals is None:
        import hxapprovals as approvals
    try:
        got = approvals.use(session['user'], service, path, body, perm, hosts)
        if got:
            return None
        req = approvals.request(session['user'], client, service, path, body, perm, hosts)
    except Exception:
        return Refusal(503, 'Four-eyes approval is required, but the approvals store cannot be reached right now')
    if req['state'] == 'approved':   # approved between the two calls
        return gate(session, service, path, body, query, client, resolve, approvals)
    return Refusal(409, 'Needs a second person\'s approval: request #%d was sent. When someone else with the %s permission '
                        'approves it under Users > Approvals, do this again to run it.' % (req['id'], PERMISSIONS[perm][0]), req['id'])


def peek_json(handler, limit=65536):
    """For http.server handlers: read the JSON body once for gate() and put it back, so the route reads it as usual.
    Returns the object, or None when there is no readable JSON object."""
    try:
        n = int(handler.headers.get('Content-Length', '0'))
    except ValueError:
        return None
    if handler.headers.get('Transfer-Encoding') or not 0 < n <= limit:
        return None
    import io
    raw = handler.rfile.read(n)
    handler.rfile = io.BytesIO(raw)
    try:
        d = json.loads(raw)
    except ValueError:
        return None
    return d if isinstance(d, dict) else None


def public(d=None):
    """Everything the Roles page needs."""
    d = d or load()
    return {'permissions': [{'key': k, 'label': v[0], 'kind': v[1], 'description': v[2], 'approvable': k in APPROVABLE}
                            for k, v in PERMISSIONS.items()],
            'roles': [describe('admin', d), describe('viewer', d)] + sorted((describe(k, d) for k in d['roles']), key=lambda r: r['name'].lower())}


def summary(session):
    """For /auth/api/me: what the browser may offer."""
    r = role_of(session)
    return {'role_name': r['name'], 'permissions': sorted(r['permissions']), 'groups': r['groups'], 'clients': r.get('clients'),
            'approval': sorted(r['approval'])}
