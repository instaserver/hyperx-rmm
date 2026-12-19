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
MAX_BATCH = 50       # requests decided together (HX APPROVALS 1.1)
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


def decide_many(items, decision, actor, now=None):
    """HX APPROVALS 1.1: the same decision for several requests, after one step-up. Each request is checked and decided
    on its own, exactly as decide() does it; one that fails never stops the others. Returns [(item, result, error)]."""
    need(isinstance(items, list) and 0 < len(items) <= MAX_BATCH, 'Choose between 1 and %d requests' % MAX_BATCH)
    need(all(isinstance(x, dict) and set(x) == {'source', 'id'} for x in items), 'Invalid request list')
    need(len({(x['source'], x['id']) for x in items}) == len(items), 'A request is listed twice')
    need(decision in DECISIONS, 'Choose approve or decline')
    if not stepped_up(actor, now): raise StepUp('Confirm it is you first')
    out = []
    for x in items:
        try:
            it, result = decide(x['source'], x['id'], decision, actor, now)
            out.append((dict(it, source=x['source']), result, None))
        except Error as e:
            out.append(({'source': x['source'], 'id': x['id'], 'title': x['id']}, None, str(e)[:200]))
        except Exception as e:   # a source that breaks never hides what happened to the others
            out.append(({'source': x['source'], 'id': x['id'], 'title': x['id']}, None, 'Could not decide (%s)' % type(e).__name__))
    return out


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
    need(post and sub in ('api/decide', 'api/decide_many'), 'Unknown route')
    if not can_decide(actor):
        h.reply(403, {'error': 'Read-only access: ask a HyperX RMM administrator to decide this'}); return
    need(h.headers.get('Origin') == 'https://' + host, 'Invalid origin')
    d = h.data(); src, item, decision = d.get('source'), d.get('id'), d.get('decision')
    who = actor.get('user', '') + ' @ ' + h.headers.get('X-HX-Client', '?')
    if sub == 'api/decide_many':
        try:
            done = decide_many(d.get('items'), decision, actor)
        except StepUp as e:
            h.hx_body = {'decision': decision, 'count': len(d.get('items') or []), 'reason': 'step-up required'}
            h.reply(403, {'error': str(e), 'need': 'stepup'}); return
        h.hx_body = {'decision': decision, 'count': len(done), 'confirmed_with': 'step-up', 'via': 'Approvals page (several at once)',
                     'items': [{'source': it['source'], 'id': it['id'], 'name': str(it.get('title', it['id']))[:120], 'ok': err is None} for it, _, err in done]}
        for it, result, err in done:
            print(f'Approvals: {who} {decision}d {it["source"]}:{it["id"]} ({str(it.get("title", ""))[:120]})' + (f' failed: {err}' if err else ''), flush=True)
        h.reply(200, {'ok': all(err is None for _, _, err in done),
                      'results': [{'source': it['source'], 'id': it['id'], 'title': it.get('title', ''), 'result': result, 'error': err} for it, result, err in done]})
        return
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


# ---------------------------------------------------------------------------------------------- REST API requests

def api_provider(store=None, run=None):
    """hxapi: actions an API token asked for (Administration > API & webhooks). Deciding one here does what that page
    does: the approver needs the permission of the action itself for the request's devices, and an approved request
    runs once, as the approver, through Patch management's own checks. (HX SECURITY REVIEW 1.2.0)"""
    def S():
        if store is not None: return store
        import hxapi
        return hxapi

    def waiting():
        out = []
        for r in S().requests(state='pending', limit=MAX_ITEMS):
            hosts = r.get('hosts') or []
            out.append({'id': r['id'], 'title': f"API: {r['kind']}" + (f" on {', '.join(hosts[:3])}" + (f' and {len(hosts) - 3} more' if len(hosts) > 3 else '') if hosts else ''),
                        'hosts': hosts, 'detail': (r.get('reason') or 'No reason given')[:200] + f" · token {r.get('token_name', '')}",
                        'requested_by': 'API token ' + str(r.get('token_name', '')), 'at': r.get('created'), 'url': '/#api'})
        return out

    def decide(item, decision, session):
        import hxrbac
        perm, hosts = hxrbac.api_access_permission('api/decide', {'id': item})
        if perm == 'admin' or not hxrbac.can(session, perm, hosts):
            raise Error('Your role does not allow this action on these devices, so you cannot decide it')
        runner = run
        if runner is None:
            import api_access
            runner = api_access.run_request
        who = session.get('user', '') + ' (Approvals page)'
        try:
            r = S().decide(item, decision == 'approve', who, runner, 'Approvals page')
        except S().Error as e:
            raise Error(str(e)) from None
        if decision != 'approve': return 'Rejected'
        return 'Approved and run' if r.get('state') == 'approved' else 'Approved, but it could not run: ' + str((r.get('result') or {}).get('error', ''))[:200]
    return waiting, decide


# ---------------------------------------------------------------------------------------------- push for new requests

NOTIFY_EVERY = 20


class Notifier:
    """Browser push for approval requests filed by any service. The services that file them (Remote, the dashboard,
    the API) cannot read the push keys, which only root holds, so Command, which runs as root, watches for new
    requests and sends the push. The first look only learns what is already waiting (no push after a restart).
    (HX SECURITY REVIEW 1.2.0)"""
    def __init__(self, sources=None, send=None):
        self.sources = sources if sources is not None else {'requests': four_eyes_provider()[0], 'api': api_provider()[0]}
        self.send = send
        self.seen = None

    def check(self):
        now = {}
        for name, pending in self.sources.items():
            try:
                for i in pending():
                    now[(name, str(i['id']))] = i
            except Exception:
                continue
        if self.seen is None:
            self.seen = set(now); return []
        new = [i for k, i in now.items() if k not in self.seen]
        self.seen = set(now)
        send = self.send
        if send is None:
            import hxwebpush
            send = hxwebpush.notify_approval
        for i in new[:10]:
            try:
                send('Approval needed: ' + str(i.get('title', ''))[:120], f"{i.get('requested_by', '')} asks: {i.get('detail', '')}"[:300],
                     '/#approvals')
            except Exception:
                pass
        return new

    def loop(self):
        while True:
            try: self.check()
            except Exception as e: print('Approvals: push check failed: ' + type(e).__name__, flush=True)
            time.sleep(NOTIFY_EVERY)


def start_notifier():
    import threading
    threading.Thread(target=Notifier().loop, daemon=True, name='approvals-push').start()
