"""HX RMM PUSH 1.0.0: one list of everything waiting for an administrator's approval, and approve or decline it from
any device (built for a phone: the Approvals page of the installed web app, opened from a push notification).

Served by hxcommand under /updates/command/approvals/ with the same private-network, administrator-workstation and
Ops sign-in checks as the rest of Command. Read-only users see the list; only administrators decide, and only after
a step-up: Identity (/auth/api/stepup) marks the session "stepup" for five minutes after a fresh two-factor code
(or a recent single sign-on). Every decision is in the audit log (approvals.decide, with what was decided and how
the person confirmed it).

Sources register themselves:

    approvals.register(name, label, pending, decide)

    pending()                    -> [{id, title, detail, requested_by, at, url}, ...]   (at most MAX_ITEMS are shown)
    decide(id, decision, session) -> short result text; decision is 'approve' or 'decline'; session is the approver's
                                    Ops session (user, role, ...); raise ValueError to refuse

Sources: Patch Center's update approvals, and four-eyes requests (hxapprovals: a second person approves a risky
action; the requester then runs it once).
"""
import json, re, time

PROVIDERS = {}
MAX_ITEMS = 100
ID = re.compile(r'[A-Za-z0-9_.:-]{1,80}\Z')
NAME = re.compile(r'[a-z][a-z0-9-]{0,31}\Z')
DECISIONS = ('approve', 'decline')


class Error(ValueError):
    pass


class StepUp(Error):
    pass


def need(ok, msg):
    if not ok: raise Error(msg)


def register(name, label, pending, decide):
    need(NAME.fullmatch(name or ''), 'Invalid approval source')
    PROVIDERS[name] = {'label': label, 'pending': pending, 'decide': decide}


def stepped_up(actor, now=None):
    v = actor.get('stepup') if isinstance(actor, dict) else None
    return isinstance(v, (int, float)) and not isinstance(v, bool) and v > (time.time() if now is None else now)


def can_decide(actor):
    """Whether the Approvals page offers Approve and Decline (each source still checks the decision itself)."""
    try:
        import hxrbac
        return not hxrbac.read_only(actor)
    except Exception:
        return isinstance(actor, dict) and actor.get('role', 'admin') == 'admin'


def pending():
    """Every source's waiting items, newest first. A failing source is shown as such and never hides the others."""
    items, problems = [], []
    for name, p in PROVIDERS.items():
        try:
            for i in p['pending']()[:MAX_ITEMS]:
                items.append(dict(i, source=name, source_label=p['label'], id=str(i['id'])))
        except Exception as e:
            problems.append(f'{p["label"]}: could not be read ({type(e).__name__})')
    items.sort(key=lambda i: -(i.get('at') or 0))
    return items[:MAX_ITEMS], problems


def decide(source, item, decision, actor, now=None):
    """Apply one decision. actor is the Ops session (dict). Raises StepUp when the session has not confirmed recently."""
    need(isinstance(source, str) and source in PROVIDERS, 'Unknown approval source')
    need(isinstance(item, str) and ID.fullmatch(item), 'Unknown request')
    need(decision in DECISIONS, 'Choose approve or decline')
    if not stepped_up(actor, now): raise StepUp('Confirm it is you first')
    waiting = {i['id']: i for i in PROVIDERS[source]['pending']()}
    need(item in waiting, 'This request is no longer waiting: someone may have decided it already')
    result = PROVIDERS[source]['decide'](item, decision, actor)
    return waiting[item], result


def web(h, post, path, actor, prefix, host):
    """Called by hxcommand's route() after the private-network, workstation and sign-in checks (and, for a POST, the
    Read-only check)."""
    sub = path[len(prefix + 'approvals/'):]
    need(h.headers.get('X-HX-Approval') == '1', 'Request guard missing')
    if not post and sub == 'api/pending':
        items, problems = pending()
        h.reply(200, {'items': items, 'problems': problems, 'can_decide': can_decide(actor),
                      'stepup_until': actor.get('stepup') if stepped_up(actor) else None, 'sources': {k: v['label'] for k, v in PROVIDERS.items()}})
        return
    need(post and sub == 'api/decide', 'Unknown route')
    if not can_decide(actor):
        h.reply(403, {'error': 'Read-only access: ask a HyperX RMM administrator to decide this'}); return
    need(h.headers.get('Origin') == 'https://' + host, 'Invalid origin')
    d = h.data(); src, item, decision = d.get('source'), d.get('id'), d.get('decision')
    who = actor.get('user', '') + ' @ ' + h.headers.get('X-HX-Client', '?')
    try:
        it, result = decide(src, item, decision, actor)
    except StepUp as e:
        h.hx_body = dict(d, reason='step-up required')
        h.reply(403, {'error': str(e), 'need': 'stepup'}); return
    # What the audit log keeps for this request (hxaudit.web_request reads hx_body): what was decided, and how the
    # person confirmed it was them.
    h.hx_body = {'source': src, 'name': it.get('title', item)[:200], 'id': item, 'decision': decision,
                 'confirmed_with': 'step-up', 'via': 'Approvals page'}
    print(f'Approvals: {who} {decision}d {src}:{item} ({it.get("title", "")[:120]})', flush=True)
    h.reply(200, {'ok': True, 'result': result})


# ---------------------------------------------------------------------------------------------- Patch Center

def patch_provider(pc):
    """Patch Center: updates some device needs that nobody approved or declined yet (auto-approved ones never wait)."""
    def waiting():
        out = []
        with pc.PLOCK, pc.db() as c:
            needed = {}
            for r in c.execute('SELECT host,data FROM inventory'):
                try:
                    for uid in json.loads(r['data']).get('updates', []): needed.setdefault(uid, []).append(r['host'])
                except (ValueError, AttributeError):
                    continue
            if not needed: return []
            decided = {r['id'] for r in c.execute('SELECT id FROM approvals')}
            ids = [u for u in needed if u not in decided]
            for i in range(0, len(ids), 500):
                part = ids[i:i + 500]
                for r in c.execute('SELECT * FROM catalog WHERE id IN (%s)' % ','.join('?' * len(part)), part):
                    hosts = sorted(needed[r['id']])
                    out.append({'id': r['id'], 'hosts': hosts, 'title': (r['kb'] + ' ' if r['kb'] else '') + r['title'],
                                'detail': f"{r['classification']}" + (f", {r['severity']}" if r['severity'] else '') +
                                          f" · {len(hosts)} device" + ('s' if len(hosts) != 1 else '') + ': ' + ', '.join(hosts[:5]) +
                                          (f' and {len(hosts) - 5} more' if len(hosts) > 5 else '') + (' · restart may be needed' if r['reboot'] else ''),
                                'requested_by': 'Patch scan', 'at': r['first_seen'], 'url': '/#patches'})
        return out

    def decide(item, decision, session):
        user = session.get('user', '')
        try:
            import hxrbac
        except ImportError:
            hxrbac = None
        if hxrbac and not hxrbac.can(session, 'patch.approve', next((i['hosts'] for i in waiting() if i['id'] == item), [])):
            raise Error('Your role does not include approving updates for these devices')
        pc.api('approve', {'ids': [item], 'state': 'approved' if decision == 'approve' else 'declined'}, user + ' (Approvals page)', time.time())
        return 'Approved: Patch Center installs it as usual (in the ring window, or with Install approved)' if decision == 'approve' else 'Declined: it will not be installed'
    return waiting, decide


# ---------------------------------------------------------------------------------------------- four-eyes requests

def four_eyes_provider(store=None):
    """hxapprovals: actions that a role may only run after someone else approves them. Approving here does what Users >
    Approvals does: the requester then repeats the action to run it, once. hxapprovals refuses your own request and a
    request your role could not run itself."""
    def S():
        if store is not None: return store
        import hxapprovals
        return hxapprovals

    def waiting():
        out = []
        for r in S().pending():
            hosts = r.get('hosts') or []
            out.append({'id': str(r['id']), 'title': f"#{r['id']} {r.get('summary', '')}", 'hosts': hosts,
                        'detail': f"{r.get('permission', '')}" + (f" · {', '.join(hosts[:5])}" + (f' and {len(hosts) - 5} more' if len(hosts) > 5 else '') if hosts else '') +
                                  ' · the requester runs it after approval',
                        'requested_by': r.get('requester', ''), 'at': r.get('created'), 'url': '/auth/users.html#approvals'})
        return out

    def decide(item, decision, session):
        try:
            S().decide(int(item), decision, session, 'Approvals page')
        except S().Error as e:
            raise Error(str(e)) from None
        return f'Approved: {item} can now be run once by the person who asked' if decision == 'approve' else 'Declined'
    return waiting, decide
