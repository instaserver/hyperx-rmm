"""Phase 4 part 2: rolling Proxmox VE node maintenance, driven against a simulated cluster.

The simulation answers the Proxmox API paths node_maintenance reads through the connector, the connector's migrate
action and the Linux agent's node actions (status, update plan, upgrade, HA maintenance mode, restart, guest shutdown
and start). Simulated time moves only when the worker waits.
"""
import importlib, json, pathlib, sys, tempfile, threading, types, unittest

from helpers import ROOT

sys.path.insert(0, str(ROOT / 'src' / 'command'))
GIB = 1024 ** 3


class Sim:
    def __init__(self, nodes=('pve1', 'pve2', 'pve3'), ha=True):
        self.t = 1_800_000_000.0
        self.nodes = {n: dict(online=True, boot='boot-%s-1' % n, total=64 * GIB, base=6 * GIB, maint=False, down_until=0, changes=3,
                              reboot_required=False, op=None, services_ok=True, zfs='all pools are healthy', upgraded=False) for n in nodes}
        self.guests = {
            101: dict(type='qemu', node='pve1', status='running', name='dc01', maxmem=8 * GIB, mem=6 * GIB),
            102: dict(type='qemu', node='pve1', status='running', name='app01', maxmem=8 * GIB, mem=4 * GIB),
            103: dict(type='lxc', node='pve1', status='running', name='ct01', maxmem=2 * GIB, mem=1 * GIB),
            104: dict(type='qemu', node='pve1', status='running', name='usb01', maxmem=4 * GIB, mem=2 * GIB, local=['usb0']),
            105: dict(type='qemu', node='pve1', status='stopped', name='old01', maxmem=4 * GIB, mem=0),
            201: dict(type='qemu', node='pve2', status='running', name='fs01', maxmem=16 * GIB, mem=12 * GIB),
        }
        if len(nodes) > 2:
            self.guests[301] = dict(type='qemu', node='pve3', status='running', name='web01', maxmem=8 * GIB, mem=6 * GIB)
        self.ha_res = {101, 201} if ha else set()
        self.ha_origin = {}
        self.tasks = {}; self.active_tasks = []; self.log = []
        self.rep = [dict(id='102-0', guest=102, target='pve2')]
        self.rep_status = {'102-0': dict(last_sync=self.t - 300, fail_count=0)}
        self.hooks = {}; self.migrate_ok = True

    # ---- helpers
    def free(self, n):
        used = self.nodes[n]['base'] + sum(g['mem'] for g in self.guests.values() if g['node'] == n and g['status'] == 'running')
        return self.nodes[n]['total'] - used

    def advance(self, s):
        self.t += s
        for n, v in self.nodes.items():
            if v['down_until'] and self.t >= v['down_until']:
                v.update(down_until=0, online=True, boot='boot-%s-%d' % (n, int(self.t)), reboot_required=False)

    # ---- connector
    def px(self, d):
        self.log.append(('px', d.get('action'), d.get('path') or d.get('vmid')))
        if d['action'] == 'features':
            return dict(features=[dict(key='inventory', label='VM status', ok=True, missing=[]), dict(key='migrate', label='Rolling node maintenance', ok=self.migrate_ok, missing=[] if self.migrate_ok else ['VM.Migrate'])])
        if d['action'] == 'migrate':
            g = self.guests[d['vmid']]
            assert g['node'] == d['node'], (g, d)
            assert not g.get('local'), 'migrated a guest with local devices'
            assert d['vmid'] not in self.ha_res, 'plain migration of an HA guest'
            g['node'] = d['target']
            upid = 'UPID:%s:0000:%d:qmigrate:%d:root@pam:' % (d['node'], len(self.tasks), d['vmid'])
            self.tasks[upid] = dict(status='stopped', exitstatus='OK')
            return dict(upid=upid)
        assert d['action'] == 'read'
        p = d['path']
        if p in self.hooks: return dict(data=self.hooks[p]())
        if p == '/cluster/status':
            return dict(data=[dict(type='cluster', name='c', quorate=1, nodes=len(self.nodes))] +
                        [dict(type='node', name=n, online=int(v['online']), ip='192.0.2.%d' % i) for i, (n, v) in enumerate(self.nodes.items(), 11)])
        if p == '/cluster/resources?type=vm':
            return dict(data=[dict(vmid=i, type=g['type'], node=g['node'], status=g['status'], name=g['name'], maxmem=g['maxmem'], mem=g['mem'], template=0)
                              for i, g in self.guests.items()])
        if p == '/cluster/ha/resources':
            return dict(data=[dict(sid='vm:%d' % i) for i in sorted(self.ha_res)])
        if p == '/cluster/ha/status/manager_status':
            return dict(data=dict(quorum=dict(quorate='1'), manager_status=dict(
                timestamp=self.t - 3, node_status={n: 'maintenance' if v['maint'] else 'online' for n, v in self.nodes.items()},
                service_status={'vm:%d' % i: dict(node=self.guests[i]['node'], state='started' if self.guests[i]['status'] == 'running' else 'stopped',
                                                  running=1 if self.guests[i]['status'] == 'running' else 0) for i in self.ha_res}),
                lrm_status={n: dict(mode='maintenance' if v['maint'] else 'active', state='maintenance' if v['maint'] else 'active', timestamp=self.t - 5)
                            for n, v in self.nodes.items() if v['online']}))
        if p == '/cluster/tasks':
            return dict(data=list(self.active_tasks))
        if p == '/cluster/replication':
            return dict(data=list(self.rep))
        if p.startswith('/nodes/'):
            parts = p.split('/'); n = parts[2]
            assert self.nodes[n]['online'], 'read from an offline node'
            if parts[3] == 'replication':
                return dict(data=[dict(id=j['id'], guest=j['guest'], target=j['target'], **self.rep_status[j['id']]) for j in self.rep
                                  if self.guests[j['guest']]['node'] == n])
            if parts[3] == 'status':
                return dict(data=dict(memory=dict(total=self.nodes[n]['total'], used=self.nodes[n]['total'] - self.free(n))))
            if parts[3] == 'qemu' and parts[5] == 'migrate':
                g = self.guests[int(parts[4])]
                return dict(data=dict(running=1, local_resources=g.get('local', []), local_disks=g.get('disks', []), allowed_nodes=[x for x in self.nodes if x != n]))
            if parts[3] == 'tasks':
                return dict(data=self.tasks[parts[4]])
        raise AssertionError('unexpected path ' + p)

    # ---- agents
    def agent(self, host, wire, timeout=None):
        n = host.lower(); v = self.nodes[n]
        self.log.append(('agent', host, wire))
        if wire in self.hooks: self.hooks[wire]()
        if not v['online']: raise RuntimeError(host + ': no answer from the agent')
        if wire == 'pve_node_status':
            return dict(is_pve=True, node=n, boot_id=v['boot'], kernel='6.8', pveversion='pve-manager/9.1.2', op=v['op'], quorate=True, dpkg_audit='',
                        zfs=v['zfs'], services={s: ('active' if v['services_ok'] else 'failed') for s in ('pve-cluster', 'corosync', 'pve-ha-lrm')})
        kind, run = wire.split(':')[:2]
        if kind == 'pve_plan':
            v['op'] = dict(run=run, op='plan', state='done', plan=dict(upgraded=v['changes'], installed=0, held=0, changes=v['changes'], reboot_required=v['reboot_required']))
        elif kind == 'pve_upgrade':
            running = [i for i, g in self.guests.items() if g['node'] == n and g['status'] == 'running']
            assert not running, 'upgrade with running guests: %s' % running
            v['op'] = dict(run=run, op='upgrade', state='done', output='Setting up pve-manager ...'); v['changes'] = 0; v['upgraded'] = True; v['reboot_required'] = True
        elif kind == 'pve_maint':
            on = wire.endswith(':on'); v['maint'] = on
            for i in sorted(self.ha_res):
                g = self.guests[i]
                if on and g['node'] == n and g['status'] == 'running':
                    others = [x for x in self.nodes if x != n and self.nodes[x]['online']]
                    tgt = max(others, key=self.free); self.ha_origin[i] = n; g['node'] = tgt
                elif not on and self.ha_origin.get(i) == n:
                    g['node'] = n; del self.ha_origin[i]
        elif kind == 'pve_reboot':
            running = [i for i, g in self.guests.items() if g['node'] == n and g['status'] == 'running']
            assert not running, 'restart with running guests: %s' % running
            v.update(online=False, down_until=self.t + 120)
        elif kind == 'pve_guest':
            vmid, what = int(wire.split(':')[2]), wire.split(':')[3]
            self.guests[vmid]['status'] = 'stopped' if what == 'shutdown' else 'running'
        else:
            raise AssertionError(wire)
        return dict(ok=True)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = pathlib.Path(tempfile.mkdtemp())
        import os
        os.environ['HXNM_STATE'] = str(self.tmp / 'nm'); os.environ['HXNM_COMPLIANCE'] = str(self.tmp / 'compliance.json')
        sys.modules.pop('node_maintenance', None)
        self.nm = importlib.import_module('node_maintenance')
        self.sim = Sim()
        self.wire_up()

    def wire_up(self):
        nm, sim = self.nm, self.sim
        nm.PX = sim.px; nm.AGENT = sim.agent; nm.clock = lambda: sim.t; nm.sleep = sim.advance
        fleet = lambda: [dict(name=n.upper(), kind='linux', version='1.0.0', online=True) for n in sim.nodes]
        nm.C = types.SimpleNamespace(fleet=fleet, HXS=types.SimpleNamespace(UPDATE_INHIBIT=self.tmp / 'inhibit'))
        import patching_actions
        nm.ACTION_OF = lambda host: self.actions.get(host); nm.PLAN = patching_actions.plan
        self.actions = {}; self.fail = {}

        def run_phase(host, action, steps, vars_, phase, save):
            placed = {i: g['node'] for i, g in sim.guests.items() if g['status'] == 'running'}
            sim.log.append(('action', host, phase, placed, sim.nodes[host.lower()]['maint']))
            ok = True; ran = False
            for x in steps:
                if x['phase'] != phase: continue
                if not ok and phase == 'before': x['state'] = 'skipped'; continue
                bad = self.fail.get((host, phase)) == x['index']
                x.update(state='failed' if bad else 'passed', message='stub'); save(steps, vars_)
                ok = ok and not bad; ran = ran or not bad
            return ok, ran
        nm.RUN_PHASE = run_phase
        self.backups(level='healthy')
        nm.save_settings({'shutdown_guests': [104]})

    def backups(self, level='healthy', available=True):
        rows = [dict(vmid=i, level=level) for i in self.sim.guests]
        (self.tmp / 'compliance.json').write_text(json.dumps(dict(backups=dict(available=available, rows=rows))))

    def run_mode(self, action, **kw):
        r = self.nm.request(dict(action=action, **kw), 'chris @ test')
        self.nm.THREAD.join(60)
        self.assertFalse(self.nm.THREAD.is_alive())
        return r, self.nm.read()

    def events(self):
        return '\n'.join(e['message'] for e in self.nm.read()['events'])

    def check_then_start(self, **kw):
        r, s = self.run_mode('check', **kw)
        self.assertEqual(s['status'], 'passed', self.events())
        return self.run_mode('start', job=s['id'], confirm=self.nm.CONFIRM, **kw)


class Maintenance(Base):
    # ------------------------------------------------------------------ readiness
    def test_check_changes_nothing(self):
        before = json.dumps(self.sim.guests, sort_keys=True)
        r, s = self.run_mode('check')
        self.assertEqual(s['status'], 'passed', self.events())
        self.assertEqual(json.dumps(self.sim.guests, sort_keys=True), before)
        self.assertFalse([x for x in self.sim.log if x[0] == 'agent' and x[2] != 'pve_node_status'])
        self.assertFalse([x for x in self.sim.log if x[0] == 'px' and x[1] not in ('read', 'features')])
        plan = s['plans']['pve1']
        self.assertEqual(plan['ha'], [101]); self.assertEqual(plan['shutdown'], [104])
        self.assertEqual(sorted(m['vmid'] for m in plan['moves']), [102, 103])

    def test_guest_with_local_device_blocks_unless_shut_down(self):
        self.nm.save_settings({'shutdown_guests': []})
        r, s = self.run_mode('check')
        self.assertEqual(s['status'], 'failed')
        self.assertIn('usb01 (104) cannot move: it uses local devices', self.events())

    def test_unreplicated_local_disks(self):
        g = self.sim.guests[102]; g['disks'] = [dict(volid='local-zfs:vm-102-disk-0', size=900 * GIB)]
        r, s = self.run_mode('check')
        self.assertEqual(s['plans']['pve1']['moves'][0]['target'], 'pve2', s['plans'])   # replicated to pve2 only
        self.sim.rep = []
        self.nm.request(dict(action='ack', confirm='INSPECTED'), 'chris') if s['status'] == 'failed' else None
        r, s = self.run_mode('check')
        self.assertEqual(s['status'], 'failed')
        self.assertIn('app01 (102) has local disks that are not replicated to another node (900 GiB)', self.events())
        self.nm.save_settings({'copy_local_disks': True})
        r, s = self.run_mode('check')
        self.assertEqual(s['status'], 'passed', self.events())

    def test_file_server_workflow(self):
        """A big non-replicated file server is shut down after the stacks stop and the HA guests drain, then started again."""
        self.sim.guests[102].update(name='fs01', disks=[dict(size=8000 * GIB)]); self.sim.rep = []
        self.nm.save_settings({'shutdown_guests': [102, 104]})
        r, s = self.check_then_start(nodes=['pve1'])
        self.assertEqual(s['status'], 'completed', self.events())
        wires = [x[2] for x in self.sim.log if x[0] == 'agent' and x[1] == 'PVE1' and x[2] != 'pve_node_status']
        order = [w.split(':')[0] + (':' + w.split(':')[-1] if w.startswith(('pve_guest', 'pve_maint')) else '') for w in wires]
        self.assertEqual(order, ['pve_plan', 'pve_maint:on', 'pve_guest:shutdown', 'pve_guest:shutdown', 'pve_upgrade', 'pve_reboot',
                                 'pve_maint:off', 'pve_guest:start', 'pve_guest:start'])
        self.assertEqual(self.sim.guests[102]['node'], 'pve1'); self.assertEqual(self.sim.guests[102]['status'], 'running')

    def test_missing_backup_blocks_and_can_be_waived(self):
        self.backups(level='critical')
        r, s = self.run_mode('check')
        self.assertEqual(s['status'], 'failed'); self.assertIn('No good backup in the last 26 hours', self.events())
        self.nm.request(dict(action='ack', confirm='INSPECTED'), 'chris')
        self.nm.save_settings({'require_backups': False})
        r, s = self.run_mode('check')
        self.assertEqual(s['status'], 'passed', self.events())

    def test_missing_agent_and_unhealthy_node_fail(self):
        self.nm.C.fleet = lambda: [dict(name='PVE1', kind='linux', version='0.9.0', online=True), dict(name='PVE2', kind='linux', version='1.0.0', online=True)]
        self.sim.nodes['pve2']['zfs'] = 'pool: tank state: DEGRADED'
        r, s = self.run_mode('check')
        ev = self.events()
        self.assertEqual(s['status'], 'failed')
        self.assertIn('pve1: agent 0.9.0, needs 1.0.0', ev); self.assertIn('pve3: no HyperX agent', ev); self.assertIn('ZFS pool: tank state: DEGRADED', ev)

    def test_not_enough_room(self):
        for n in ('pve2', 'pve3'): self.sim.nodes[n]['total'] = 24 * GIB
        r, s = self.run_mode('check')
        self.assertEqual(s['status'], 'failed'); self.assertIn('HA guests need 8.0 GiB', self.events())

    def test_conflicting_task_and_failed_replication(self):
        self.sim.active_tasks = [dict(type='vzdump', node='pve2', id='201')]
        self.sim.rep_status['102-0'].update(fail_count=2, error='no route')
        r, s = self.run_mode('check')
        ev = self.events()
        self.assertIn('vzdump on pve2', ev); self.assertIn('Replication 102-0 failing: no route', ev)

    def test_token_without_migrate(self):
        self.sim.migrate_ok = False
        r, s = self.run_mode('check')
        self.assertEqual(s['status'], 'failed'); self.assertIn('missing VM.Migrate', self.events())

    def test_single_node_refused(self):
        self.sim = Sim(nodes=('pve1',)); self.wire_up()
        r, s = self.run_mode('check')
        self.assertIn('two or more nodes', self.events())

    # ------------------------------------------------------------------ start guards
    def test_start_needs_fresh_check_and_confirmation(self):
        with self.assertRaisesRegex(self.nm.Error, 'readiness checks first'):
            self.nm.request(dict(action='start', confirm=self.nm.CONFIRM), 'chris')
        r, s = self.run_mode('check')
        with self.assertRaisesRegex(self.nm.Error, 'Type START MAINTENANCE'):
            self.nm.request(dict(action='start', job=s['id'], confirm='yes'), 'chris')
        self.sim.t += 16 * 60
        with self.assertRaisesRegex(self.nm.Error, 'valid for 15 minutes'):
            self.nm.request(dict(action='start', job=s['id'], confirm=self.nm.CONFIRM), 'chris')

    def test_update_center_interlock(self):
        r, s = self.run_mode('check')
        (self.tmp / 'inhibit').write_text('1')
        with self.assertRaisesRegex(self.nm.Error, 'Update Center'):
            self.nm.request(dict(action='start', job=s['id'], confirm=self.nm.CONFIRM), 'chris')

    # ------------------------------------------------------------------ full runs
    def test_rolling_run_restores_everything(self):
        before = {i: (g['node'], g['status']) for i, g in self.sim.guests.items()}
        r, s = self.check_then_start()
        ev = self.events()
        self.assertEqual(s['status'], 'completed', ev)
        self.assertEqual({i: (g['node'], g['status']) for i, g in self.sim.guests.items()}, before)
        self.assertTrue(all(v['upgraded'] for v in self.sim.nodes.values()))
        self.assertEqual({n: v['result'] for n, v in s['node_results'].items()}, {n: 'updated and restarted' for n in self.sim.nodes})
        # One node at a time, in order, and HA maintenance mode always turned off again.
        reboots = [x[1] for x in self.sim.log if x[0] == 'agent' and x[2].startswith('pve_reboot')]
        self.assertEqual(reboots, ['PVE1', 'PVE2', 'PVE3'])
        self.assertFalse(any(v['maint'] for v in self.sim.nodes.values()))
        self.assertIn('guests back where they were', ev)

    def test_node_without_updates_is_skipped(self):
        for v in self.sim.nodes.values(): v['changes'] = 0
        self.sim.nodes['pve2']['changes'] = 2
        r, s = self.check_then_start()
        self.assertEqual(s['status'], 'completed', self.events())
        self.assertEqual(s['node_results']['pve1']['result'], 'skipped')
        self.assertEqual(s['node_results']['pve2']['result'], 'updated and restarted')
        self.assertFalse([x for x in self.sim.log if x[0] == 'agent' and x[1] == 'PVE1' and x[2].startswith(('pve_maint', 'pve_reboot'))])

    def test_force_reboot_and_selected_nodes(self):
        for v in self.sim.nodes.values(): v['changes'] = 0
        r, s = self.check_then_start(nodes=['pve3'], force_reboot=True)
        self.assertEqual(s['status'], 'completed', self.events())
        self.assertEqual(list(s['node_results']), ['pve3']); self.assertEqual(s['node_results']['pve3']['result'], 'restarted')

    def test_cluster_without_ha(self):
        self.sim = Sim(nodes=('pve1', 'pve2'), ha=False); self.wire_up()
        r, s = self.check_then_start()
        self.assertEqual(s['status'], 'completed', self.events())
        self.assertFalse([x for x in self.sim.log if x[0] == 'agent' and x[2].startswith('pve_maint')])
        self.assertEqual(self.sim.guests[101]['node'], 'pve1')

    def test_abort_finishes_current_node_and_stops(self):
        nm = self.nm
        state = {}

        def request_abort():
            if not state:
                state['done'] = True
                s = nm.read(); nm.request(dict(action='abort', job=s['id']), 'chris')
        orig = self.sim.agent

        def agent(host, wire, timeout=None):
            if wire.startswith('pve_upgrade'): request_abort()
            return orig(host, wire, timeout)
        nm.AGENT = agent
        r, s = self.check_then_start()
        self.assertEqual(s['status'], 'aborted', self.events())
        self.assertEqual(list(s['node_results']), ['pve1'])
        self.assertFalse(self.sim.nodes['pve2']['upgraded'])
        self.assertEqual(self.sim.guests[102]['node'], 'pve1'); self.assertFalse(self.sim.nodes['pve1']['maint'])
        with self.assertRaisesRegex(nm.Error, 'acknowledge'):
            nm.request(dict(action='check'), 'chris')
        nm.request(dict(action='ack', confirm='INSPECTED'), 'chris')
        r, s = self.run_mode('check')
        self.assertEqual(s['status'], 'passed')

    def test_node_that_does_not_come_back_stops_the_run(self):
        orig = self.sim.agent

        def agent(host, wire, timeout=None):
            r = orig(host, wire, timeout)
            if wire.startswith('pve_reboot'): self.sim.nodes[host.lower()]['down_until'] = self.sim.t + 10 ** 6
            return r
        self.nm.AGENT = agent
        r, s = self.check_then_start()
        self.assertEqual(s['status'], 'aborted')
        self.assertIn('Timed out: pve1 restarted', self.events())
        self.assertFalse(self.sim.nodes['pve2']['upgraded'])

    def test_settings_validation_and_schedule_window(self):
        nm = self.nm
        with self.assertRaises(nm.Error): nm.save_settings({'shutdown_guests': ['104; rm']})
        with self.assertRaises(nm.Error): nm.save_settings({'schedule': dict(enabled=True, weekday=9, time='02:00', launch_minutes=30)})
        s = nm.save_settings({'schedule': dict(enabled=True, weekday=6, time='02:00', launch_minutes=30, nodes=['pve1'])})
        self.assertTrue(s['schedule']['enabled'])
        import time as T
        sunday = T.mktime((2026, 12, 20, 2, 10, 0, 0, 0, -1))
        self.assertEqual(nm.window(s['schedule'], sunday), '2026-12-20@02:00')
        self.assertIsNone(nm.window(s['schedule'], sunday + 3600))

    def test_tickets_only_while_waiting(self):
        nm = self.nm
        self.assertFalse(nm.allowed('PVE1', 'linux', 'pve_reboot:' + 'a' * 32))
        with nm.WLOCK: nm.WIRES.add(('PVE1', 'pve_reboot:' + 'a' * 32))
        self.assertTrue(nm.allowed('PVE1', 'linux', 'pve_reboot:' + 'a' * 32))
        self.assertFalse(nm.allowed('PVE1', 'windows', 'pve_reboot:' + 'a' * 32))


class Actions(Base):
    """Custom Patching Actions attached to a node run around its maintenance."""
    def action(self, host):
        self.actions[host] = dict(name='File server', before=[dict(type='pause', minutes=0), dict(type='pause', minutes=0)],
                                  after=[dict(type='pause', minutes=0)])

    def test_before_and_after_steps_wrap_the_node(self):
        self.action('PVE1')
        before = {i: g['node'] for i, g in self.sim.guests.items() if g['status'] == 'running'}
        r, s = self.check_then_start()
        self.assertEqual(s['status'], 'completed', self.events())
        acts = [x for x in self.sim.log if x[0] == 'action']
        self.assertEqual([(x[1], x[2]) for x in acts], [('PVE1', 'before'), ('PVE1', 'after')])
        self.assertEqual(acts[0][3], before); self.assertFalse(acts[0][4])          # before: nothing moved yet
        self.assertEqual(acts[1][3], before); self.assertFalse(acts[1][4])          # after: everything back, maintenance off
        log = self.sim.log
        self.assertLess(log.index(acts[0]), next(i for i, x in enumerate(log) if x[0] == 'agent' and x[2].startswith('pve_maint')))
        self.assertGreater(log.index(acts[1]), max(i for i, x in enumerate(log) if x[0] == 'agent' and x[1] == 'PVE1' and x[2].startswith('pve_reboot')))
        self.assertIn('patching action "File server": 2 steps before, 1 after', self.events())
        self.assertEqual(s['action_runs']['pve1']['name'], 'File server')

    def test_failed_before_step_leaves_node_untouched(self):
        self.action('PVE1'); self.fail[('PVE1', 'before')] = 1
        r, s = self.check_then_start()
        self.assertEqual(s['status'], 'aborted')
        self.assertIn('a before-restart step of "File server" failed; the node was not changed', self.events())
        self.assertFalse([x for x in self.sim.log if x[0] == 'agent' and x[2].startswith(('pve_maint', 'pve_upgrade', 'pve_reboot'))])
        self.assertEqual([(x[1], x[2]) for x in self.sim.log if x[0] == 'action'], [('PVE1', 'before'), ('PVE1', 'after')])

    def test_failed_after_step_stops_before_next_node(self):
        self.action('PVE1'); self.fail[('PVE1', 'after')] = 0
        r, s = self.check_then_start()
        self.assertEqual(s['status'], 'aborted')
        self.assertIn('after-restart step of "File server" failed', self.events())
        self.assertTrue(self.sim.nodes['pve1']['upgraded']); self.assertFalse(self.sim.nodes['pve2']['upgraded'])


class AgentSide(unittest.TestCase):
    """The agent accepts node maintenance tickets only in their exact form, and only on Proxmox VE."""
    def test_wire_forms(self):
        src = (ROOT / 'src/agent-release/linux-agent.py').read_text()
        ns = {}
        start = src.index('PVE_WIRES='); end = src.index('PVE_SERVICES=')
        exec(src[start:end] + src[src.index('def pve_wire'):src.index('def pve_node()')], ns)
        ok = ['pve_plan:' + 'a' * 32, 'pve_upgrade:' + 'b' * 32, 'pve_maint:' + 'c' * 32 + ':on', 'pve_guest:' + 'd' * 32 + ':104:shutdown']
        bad = ['pve_plan:xyz', 'pve_maint:' + 'c' * 32 + ':maybe', 'pve_guest:' + 'd' * 32 + ':104;reboot:start', 'pve_guest:' + 'd' * 32 + ':12:start']
        self.assertTrue(all(ns['pve_wire'](w) for w in ok))
        self.assertFalse(any(ns['pve_wire'](w) for w in bad))
        self.assertIn("if action.startswith('pve_'):return IS_PVE and pve_wire(action) is not None", src)

    def test_apt_plan_parser(self):
        src = (ROOT / 'src/agent-release/linux-agent.py').read_text()
        ns = {}
        exec(src[src.index('def pve_apt_plan'):src.index('def pve_op_last')], ns)
        self.assertEqual(ns['pve_apt_plan']('Inst pve-manager [9.1.1] (9.1.2 x)\n1 upgraded, 0 newly installed, 0 to remove and 2 not upgraded.\n'),
                         dict(upgraded=1, installed=0, held=2, changes=1))
        with self.assertRaisesRegex(RuntimeError, 'removals'):
            ns['pve_apt_plan']('Remv foo\n0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.\n')


if __name__ == '__main__':
    unittest.main()
