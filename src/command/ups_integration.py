"""HyperX RMM UPS integration 1.0.0 inside hxcommand: the UPS monitor, the shutdown plan runner and the wizard's routes.

The monitor reads every configured UPS from its NUT server every POLL seconds (read only, see src/common/hxups.py),
writes the live state for the dashboard, logs every change in the Activity log and sends a notification (hxnotify:
e-mail and Teams) when a UPS goes on battery, reports a low battery, gets power back, needs a new battery or cannot be
read.

The shutdown plan shuts devices down step by step (for example virtual machines, then the Proxmox nodes), through the
Script Library's audited path (every command is in its run history). It runs on its own only when an administrator
armed it (approved exactly that plan). A plan that is not armed only notifies when its conditions are met; an
administrator can then run it from the page with a typed confirmation. Nothing is ever undone automatically: power
coming back stops the steps not started yet, but devices already shut down stay off until someone starts them.

Routes (api/ups/*, after hxcommand's private-network, workstation, sign-in and read-only checks):
    test, save, remove, plan, plan/delete, arm, disarm, run, cancel
"""
import concurrent.futures, json, secrets, threading, time
import hxups

VERSION = '1.0.0'
POLL = 5             # seconds between readings
FAILS = 3            # readings in a row that must fail before "unreachable" is reported
EVENTS = 50
STEP_TIMEOUT = 120   # per device: issuing the shutdown

LOCK = threading.RLock()
MEM = {}             # name -> {'status', 'error', 'failures', 'battery_since', 'reported'}
RUN = {'run': None}  # the current or last plan run
CANCEL = threading.Event()
EVENT_LOG = []
CTX = {}             # set by start(): C (command module), broker, log, notify


def _now(): return time.time()


def _event(text, notify=None):
    """Activity log line, the page's recent events and (when notify is a subject) a notification."""
    with LOCK:
        EVENT_LOG.insert(0, dict(at=_now(), text=text[:300])); del EVENT_LOG[EVENTS:]
    try: CTX['log']('UPS', text[:300])
    except Exception: pass
    if notify:
        def body():
            try:
                import hxnotify
                if hxnotify.configured(): hxnotify.send('HyperX RMM UPS: ' + notify, text)
            except Exception: pass
        threading.Thread(target=body, daemon=True, name='ups-notify').start()


def _describe(name, st):
    bits = [st['label']]
    if st.get('charge') is not None: bits.append(f'battery {st["charge"]:g} %')
    if st.get('runtime') is not None: bits.append(f'runtime {hxups.duration(st["runtime"])}')
    if st.get('load') is not None: bits.append(f'load {st["load"]:g} %')
    return f'{name}: ' + ', '.join(bits)


def transitions(name, old, new, now):
    """Events (text, notify subject or None) for a change from one reading to the next. Pure: tested on its own."""
    out = []
    if new is None: return out
    o = old or {}
    if new['on_battery'] and not o.get('on_battery'): out.append((_describe(name, new) + '. Mains power is out or the UPS switched to battery.', f'{name} is on battery'))
    if new['low_battery'] and not o.get('low_battery'): out.append((_describe(name, new) + '. The UPS reports a low battery.', f'{name} battery low'))
    if new['forced'] and not o.get('forced'): out.append((_describe(name, new) + '. The UPS ordered a forced shutdown (FSD).', f'{name} forced shutdown'))
    if old and o.get('on_battery') and not new['on_battery'] and new['online']: out.append((_describe(name, new) + '. Mains power is back.', f'{name} power restored'))
    if new['replace_battery'] and not o.get('replace_battery'): out.append((_describe(name, new) + '. The UPS asks for a new battery.', f'{name} needs a new battery'))
    if 'OVER' in new['flags'] and 'OVER' not in (o.get('flags') or []): out.append((_describe(name, new) + '. The UPS is overloaded.', f'{name} overloaded'))
    if old is None and not out: out.append((_describe(name, new) + '. Monitoring started.', None))
    return out


# ---------------------------------------------------------------------------------------------- monitor
def poll_once(now=None, read=None):
    """One round: read every UPS, report changes, check the plan. read(host, port, ups) is replaced in tests."""
    now = now or _now(); read = read or hxups.read_ups
    s = hxups.settings(); systems = s['systems']
    for name in list(MEM):
        if name not in systems: MEM.pop(name, None)
    for name, v in systems.items():
        m = MEM.setdefault(name, dict(status=None, error=None, failures=0, battery_since=None, reported=False, plan_noted=False))
        try:
            st = read(v['host'], v.get('port', hxups.PORT), v['ups'])
        except Exception as e:
            m['failures'] += 1; m['error'] = str(e)[:200] if isinstance(e, hxups.Problem) else type(e).__name__
            if m['failures'] == FAILS and not m['reported']:
                m['reported'] = True
                _event(f'{name}: cannot read the UPS from its NUT server ({m["error"]}).' + (' It was on battery at the last reading.' if (m['status'] or {}).get('on_battery') else ''), f'{name} unreachable')
            continue
        if m['reported']: _event(f'{name}: the UPS can be read again.', f'{name} reachable again')
        for text, subject in transitions(name, m['status'], st, now): _event(text, subject)
        m.update(status=st, error=None, failures=0, reported=False)
        if st['on_battery']: m['battery_since'] = m['battery_since'] or now
        elif st['online']: m['battery_since'] = None; m['plan_noted'] = False
    check_plan(s, now)
    write_state(now)


def check_plan(s, now):
    plan = s.get('plan')
    if not plan or plan.get('ups') not in MEM: return
    m = MEM[plan['ups']]
    reason = hxups.due(plan.get('trigger') or {}, m['status'], m['battery_since'], now)
    if not reason or m['plan_noted']: return
    m['plan_noted'] = True  # once per battery event; power back resets it
    with LOCK: busy = RUN['run'] and RUN['run']['state'] == 'running'
    if busy: return
    if hxups.armed(plan):
        start_run(plan, f'{plan["ups"]}: {reason}', 'UPS trigger (plan armed by ' + str(plan['armed'].get('by')) + ')')
    else:
        _event(f'Shutdown plan conditions met ({plan["ups"]}: {reason}), but the plan is not armed, so nothing was shut down. '
               'An administrator can run it now on Integrations › UPS.', 'shutdown plan needs approval')


def write_state(now):
    with LOCK:
        d = dict(sampled=now, version=VERSION,
                 systems={k: dict(status=m.get('status'), error=m.get('error') if m.get('failures') else None,
                                  failures=m.get('failures', 0), battery_since=m.get('battery_since')) for k, m in MEM.items()},
                 run=RUN['run'], events=EVENT_LOG[:EVENTS])
    try: hxups.write_live(d)
    except OSError: pass


def monitor():
    prev = hxups.live().get('run')
    if isinstance(prev, dict) and prev.get('state') == 'running':
        prev.update(state='interrupted', finished=_now(), note='hxcommand restarted during the run; the steps not started were not run')
        RUN['run'] = prev; _event('A shutdown plan run was interrupted by a restart of hxcommand. Steps not started were not run.', 'shutdown plan interrupted')
    elif isinstance(prev, dict): RUN['run'] = prev
    while True:
        started = time.monotonic()
        try:
            if hxups.configured() or MEM: poll_once()
        except Exception as e:
            try: CTX['log']('UPS', 'UPS monitor error: ' + type(e).__name__)
            except Exception: pass
        time.sleep(max(1.0, POLL - (time.monotonic() - started)))


def start(C, broker, log):
    CTX.update(C=C, broker=broker, log=log)
    threading.Thread(target=monitor, daemon=True, name='ups-monitor').start()


# ---------------------------------------------------------------------------------------------- shutdown plan runs
def _kinds():
    try: return CTX['C'].registered()
    except Exception: return {}


def _online():
    """{device: online} from the Agent Fleet snapshot (None when it is unavailable)."""
    try:
        f = json.loads(CTX['C'].FLEET.read_text())
        if f.get('collection_ok') is not True or not 0 <= _now() - f['sampled'] <= 120: return None
        return {a['name']: a.get('online') is True for a in f.get('agents', []) if isinstance(a, dict) and a.get('enrolled') is not False}
    except Exception: return None


def shutdown_device(host, kind, actor):
    """Issue the shutdown on one device through the Script Library's audited path. Returns (ok, message)."""
    shell, body = hxups.shutdown_script(kind)
    try:
        d = CTX['broker']({'op': 'run', 'host': host, 'name': 'UPS shutdown plan: shut down', 'shell': shell, 'body': body,
                           'timeout': 60, 'actor': actor[:80], 'target': 'UPS shutdown plan'}, STEP_TIMEOUT)
    except Exception as e: return False, str(e)[:200]
    out = d.get('output') or ''
    if 'HXUPS-OK' in out: return True, next((ln.split('HXUPS-OK', 1)[1].strip() for ln in out.splitlines() if 'HXUPS-OK' in ln), 'shutdown issued') or 'shutdown issued'
    return False, (next((ln.split('HXUPS-ERR', 1)[1].strip() for ln in out.splitlines() if 'HXUPS-ERR' in ln), '') or d.get('message') or 'the shutdown command did not confirm')[:200]


def start_run(plan, reason, actor, power_watch=True):
    with LOCK:
        if RUN['run'] and RUN['run']['state'] == 'running': raise hxups.Problem('The shutdown plan is already running')
        run = dict(id=secrets.token_hex(6), state='running', started=_now(), finished=None, reason=reason, by=actor, ups=plan['ups'], power_watch=power_watch,
                   steps=[dict(name=s['name'], wait=s['wait'], state='waiting', started=None, finished=None,
                               devices={h: dict(state='waiting', message='') for h in s['devices']}) for s in plan['steps']])
        RUN['run'] = run; CANCEL.clear()
    _event(f'Shutdown plan started by {actor}: {reason}. ' + ' → '.join(f'{s["name"]} ({", ".join(s["devices"])})' for s in plan['steps']), 'shutdown plan started')
    threading.Thread(target=execute, args=(run, actor), daemon=True, name='ups-shutdown').start()
    return run


def _power_back(run):
    m = MEM.get(run['ups']) or {}
    st = m.get('status')
    return run.get('power_watch') and st is not None and not m.get('failures') and st.get('online') and not st.get('on_battery')


def execute(run, actor, sleep=time.sleep):
    kinds = _kinds()
    for i, step in enumerate(run['steps']):
        if CANCEL.is_set(): return _finish(run, 'cancelled', 'Cancelled by an administrator. The steps not started were not run.')
        if i and _power_back(run): return _finish(run, 'stopped', 'Mains power came back, so the steps not started were not run. Devices already shut down stay off until someone starts them.')
        step.update(state='running', started=_now()); write_state(_now())
        hosts = list(step['devices'])
        with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(hosts))) as ex:
            futs = {}
            for h in hosts:
                k = kinds.get(h)
                if k not in ('linux', 'windows'): step['devices'][h].update(state='failed', message='no longer an enrolled agent'); continue
                step['devices'][h]['state'] = 'sending'; futs[ex.submit(shutdown_device, h, k, 'UPS shutdown plan (' + actor + ')')] = h
            for f in concurrent.futures.as_completed(futs):
                h = futs[f]; ok, msg = f.result()
                step['devices'][h].update(state='shutting down' if ok else 'failed', message=msg); write_state(_now())
        sent = [h for h in hosts if step['devices'][h]['state'] == 'shutting down']
        deadline = _now() + step['wait']
        while sent and step['wait'] and _now() < deadline and not CANCEL.is_set() and not _power_back(run):
            on = _online()
            if on is not None:
                for h in sent:
                    if on.get(h) is False: step['devices'][h]['state'] = 'off'
                if all(step['devices'][h]['state'] == 'off' for h in sent): break
            write_state(_now()); sleep(10)
        step.update(state='done' if all(x['state'] in ('shutting down', 'off') for x in step['devices'].values()) else 'partly failed', finished=_now())
        failed = [h for h, x in step['devices'].items() if x['state'] == 'failed']
        _event(f'Shutdown plan step "{step["name"]}": ' + (f'shutdown sent to {", ".join(sent)}' if sent else 'nothing sent') + (f'; failed on {", ".join(failed)} ({"; ".join(step["devices"][h]["message"] for h in failed)[:200]})' if failed else '') + '.',
               'shutdown step failed' if failed else None)
    bad = any(s['state'] != 'done' for s in run['steps'])
    return _finish(run, 'finished with errors' if bad else 'finished', 'Every step ran.' if not bad else 'Every step ran; some devices did not confirm the shutdown.')


def _finish(run, state, note):
    run.update(state=state, finished=_now(), note=note); write_state(_now())
    _event(f'Shutdown plan {state}. {note}', 'shutdown plan ' + state)
    return run


# ---------------------------------------------------------------------------------------------- web
def preview(plan, kinds, online):
    """What each step would do now (no remote call): device kind, online state, the command."""
    out = []
    for s in plan['steps']:
        out.append(dict(name=s['name'], wait=s['wait'], devices=[dict(name=h, kind=kinds.get(h), online=None if online is None else online.get(h),
                                                                        command='systemctl poweroff (in 10 s)' if kinds.get(h) == 'linux' else 'shutdown.exe /s /f /t 15' if kinds.get(h) == 'windows' else 'not an enrolled agent')
                                                                   for h in s['devices']]))
    return out


def state(kinds):
    p = hxups.public(); d = hxups.live()
    fresh = isinstance(d.get('sampled'), (int, float)) and 0 <= _now() - d['sampled'] <= hxups.STALE
    plan = p['plan']
    return dict(version=VERSION, systems=p['systems'], plan=plan, live=d.get('systems') if fresh else None, monitor_fresh=fresh,
                run=RUN['run'] or d.get('run'), events=(EVENT_LOG or d.get('events') or [])[:20],
                devices=[dict(name=n, kind=k) for n, k in sorted(kinds.items())],
                preview=preview(plan, kinds, _online()) if plan else None, trigger_text=hxups.describe_trigger(plan['trigger']) if plan else None)


def handle(r, d, who, kinds):
    log = CTX.get('log') or (lambda *a: None)
    if r == 'test':
        out = hxups.check(d); return out
    if r == 'save':
        out = hxups.save(d.get('name'), d, who); log(who, f'UPS added: {out["name"]} ({out["ups"]}@{out["host"]}:{out["port"]})'); return out
    if r == 'remove':
        hxups.remove(d.get('name')); log(who, f'UPS removed: {str(d.get("name")).upper()}'); return dict(ok=True)
    if r == 'plan':
        plan, disarmed = hxups.save_plan(d.get('plan'), kinds, who)
        log(who, 'UPS shutdown plan saved' + (' (it was armed: now disarmed until approved again)' if disarmed else '')); return dict(plan=hxups.plan_public(), disarmed=disarmed)
    if r == 'plan/delete':
        with LOCK: hxups.need(not (RUN['run'] and RUN['run']['state'] == 'running'), 'The plan is running. Cancel it first.')
        hxups.delete_plan(); log(who, 'UPS shutdown plan deleted'); return dict(ok=True)
    if r == 'arm':
        hxups.need(d.get('confirm') == 'ARM', 'Type ARM to confirm')
        hxups.arm(d.get('digest'), who); _event(f'Shutdown plan armed by {who}: it now runs on its own when its conditions are met.', 'shutdown plan armed'); return dict(plan=hxups.plan_public())
    if r == 'disarm':
        hxups.disarm(); _event(f'Shutdown plan disarmed by {who}: it now only notifies.', 'shutdown plan disarmed'); return dict(plan=hxups.plan_public())
    if r == 'run':
        hxups.need(d.get('confirm') == 'SHUT DOWN', 'Type SHUT DOWN to confirm')
        s = hxups.settings(); plan = s.get('plan'); hxups.need(plan, 'There is no shutdown plan')
        hxups.need(d.get('digest') == hxups.digest(plan), 'The plan changed since you opened it. Reload the page and check it again.')
        run = start_run(plan, 'started by hand', who, power_watch=False); return dict(run=run)
    if r == 'cancel':
        with LOCK: hxups.need(RUN['run'] and RUN['run']['state'] == 'running', 'The shutdown plan is not running')
        CANCEL.set(); _event(f'Shutdown plan cancel requested by {who}. Devices already shut down stay off.', None); return dict(ok=True)
    raise ValueError('Unknown route')


def web(h, r, d, who, kinds):
    try: h.reply(200, handle(r, d, who, kinds))
    except hxups.Problem as e: h.reply(400, dict(error=str(e)))
