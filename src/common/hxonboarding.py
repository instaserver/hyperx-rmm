#!/usr/bin/env python3
"""HyperX RMM onboarding checklist: the first-run guide under Workspace › Getting started (HX ONBOARDING 1.0).

The checklist walks a new installation through clients, agents, alerts and backups. Most steps tick themselves: the
page reads what is already configured (clients, enrolled agents, notification channels, policies, backup targets and
plans) through the APIs it already uses. This module keeps only what a person decided, for the whole server:

  a step an administrator skipped ("we have one customer, no clients needed"),
  a step marked done by hand (one the server cannot see, such as reviewing the alert thresholds),
  whether the guide is hidden (it then leaves the top of the sidebar and the dashboard).

State file: /var/lib/hyperx-rmm/groups/onboarding.json (the dashboard may write that group-shared folder; the server
backup includes it). No secrets in it.

{"schema": 1, "hidden": false, "hidden_by": "", "hidden_at": null,
 "steps": {"clients": {"state": "skipped", "by": "ann @ Default", "at": 1800000000}}}
"""
import json, os, pathlib, tempfile, threading, time

STATE = pathlib.Path(os.environ.get('HX_ONBOARDING', '/var/lib/hyperx-rmm/groups/onboarding.json'))

# Every step of the checklist, in order. The page decides whether a step is done from live data; MANUAL steps can also
# be marked done by hand, because the server cannot tell whether someone looked at them.
STEPS = ('clients', 'agent', 'assign', 'notify', 'thresholds', 'server-backup', 'device-backup', 'admin',
         'certificate', 'integrations')
MANUAL = frozenset({'thresholds'})
REQUIRED = frozenset({'agent', 'notify', 'server-backup'})   # cannot be skipped: the server is not safe to rely on without them
ACTIONS = ('skip', 'done', 'undo', 'hide', 'show', 'reset')

_lock = threading.Lock()


class Error(ValueError):
    pass


def _empty():
    return {'schema': 1, 'hidden': False, 'hidden_by': '', 'hidden_at': None, 'steps': {}}


def _clean(raw):
    out = _empty()
    if not isinstance(raw, dict):
        return out
    out['hidden'] = raw.get('hidden') is True
    if out['hidden']:
        out['hidden_by'] = str(raw.get('hidden_by') or '')[:200]
        at = raw.get('hidden_at')
        out['hidden_at'] = at if isinstance(at, (int, float)) and not isinstance(at, bool) else None
    steps = raw.get('steps') if isinstance(raw.get('steps'), dict) else {}
    for k in STEPS:
        v = steps.get(k)
        if not isinstance(v, dict) or v.get('state') not in ('skipped', 'done'):
            continue
        if v['state'] == 'done' and k not in MANUAL or v['state'] == 'skipped' and k in REQUIRED:
            continue
        at = v.get('at')
        out['steps'][k] = {'state': v['state'], 'by': str(v.get('by') or '')[:200],
                           'at': at if isinstance(at, (int, float)) and not isinstance(at, bool) else None}
    return out


def load(path=None):
    """The saved decisions. Never raises: a missing or damaged file means nothing was decided yet."""
    try:
        return _clean(json.loads(pathlib.Path(path or STATE).read_text()))
    except (OSError, ValueError):
        return _empty()


def _save(d, path=None):
    p = pathlib.Path(path or STATE)
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix='.onboarding-', dir=str(p.parent))
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(d, f, indent=1, sort_keys=True)
            f.write('\n')
        os.chmod(tmp, 0o660)
        os.replace(tmp, p)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def apply(action, d, actor, now=None, path=None):
    """Change the checklist and return the new state. Raises Error with a message for the page."""
    if action not in ACTIONS:
        raise Error('Unknown action')
    d = d if isinstance(d, dict) else {}
    now = time.time() if now is None else now
    actor = str(actor or '')[:200]
    with _lock:
        s = load(path)
        if action in ('skip', 'done', 'undo'):
            step = d.get('step')
            if step not in STEPS:
                raise Error('Unknown step')
            if action == 'skip' and step in REQUIRED:
                raise Error('This step cannot be skipped')
            if action == 'done' and step not in MANUAL:
                raise Error('This step is ticked when HyperX RMM sees it configured')
            if action == 'undo':
                s['steps'].pop(step, None)
            else:
                s['steps'][step] = {'state': 'skipped' if action == 'skip' else 'done', 'by': actor, 'at': now}
        elif action == 'hide':
            s.update(hidden=True, hidden_by=actor, hidden_at=now)
        elif action == 'show':
            s.update(hidden=False, hidden_by='', hidden_at=None)
        else:   # reset: start the guide over
            s = _empty()
        _save(s, path)
        return s
