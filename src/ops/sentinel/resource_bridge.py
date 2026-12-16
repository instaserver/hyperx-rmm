"""Ops resource cards use authenticated agent reports for enrolled hosts.
Legacy (V3/Glances) inventory is retained only for hosts not yet enrolled.
This module runs in the root collector, never in the HTTP request handler.
"""
import math
from . import protocol as p

def percent(value):
    return round(float(value),2) if type(value) in (int,float) and math.isfinite(value) and 0<=value<=100 else None

def severity(values):
    # (cpu, memory, disk) against Settings -> Warnings & thresholds (defaults 75/80/80 warning, 90 critical).
    import hxalerts
    levels=[hxalerts.tiered(v,'resource.%s_warning'%k,'resource.%s_critical'%k) for v,k in zip(values,('cpu','memory','disk'))]
    if 'critical' in levels: return 'critical'
    if 'warning' in levels: return 'warning'
    return 'unknown' if any(v is None for v in values) else 'healthy'

def offline_level():
    import hxalerts
    return hxalerts.level('agent.offline')

def age_ok(value,now,minimum,maximum):
    return type(value) in (int,float) and math.isfinite(value) and minimum<=now-value<=maximum

def overlay(snapshot,now,heartbeat_seconds=240):
    rows={str(r['name']).upper():dict(r,telemetry_source='Legacy V3 / Glances') for r in snapshot['servers']}
    try: agents=p.enrolled()
    except (OSError,ValueError,TypeError):
        # Do not falsely label a possibly enrolled legacy observation as authoritative.
        for r in rows.values(): r.update(cpu=None,memory=None,disk=None,disk_mount='Unknown',level='unknown',status='Agent registry unavailable',telemetry_source='Unknown')
        snapshot['servers']=list(rows.values());snapshot['agent_bridge_status']='Registry unavailable';return
    for name,kind in agents.items():
        r=p.report(name,'heartbeat') or {}
        fresh=age_ok(r.get('received'),now,0,heartbeat_seconds) and age_ok(r.get('sampled'),now,-300,heartbeat_seconds+300)
        cpu=percent(r.get('cpu')) if fresh else None; memory=percent(r.get('memory')) if fresh else None
        disks={k:percent(v) for k,v in r.get('disks',{}).items()} if fresh else {}
        known=[(v,k) for k,v in disks.items() if v is not None]
        disk,mount=max(known) if known else (None,'Unknown')
        status='Agent online' if fresh else 'Agent stale' if r else 'Awaiting agent heartbeat'
        rows[name]=dict(name=name,cpu=cpu,memory=memory,disk=disk,disk_mount=mount,status=status,level=severity((cpu,memory,disk)) if fresh else offline_level() if r else 'unknown',telemetry_source='HyperX RMM Agent',metric_epoch=r.get('received') if fresh else None)
    snapshot['servers']=sorted(rows.values(),key=lambda r:r['name'].upper())
    snapshot['agent_bridge_status']='OK'
    snapshot['agent_heartbeat_seconds']=heartbeat_seconds

def config_threshold(config):
    # Settings -> Warnings & thresholds wins once an administrator saved it; else sentinel.json's heartbeat_seconds.
    import hxalerts
    if hxalerts.FILE.exists(): return hxalerts.seconds('agent.offline')
    try:
        v=p.read_json(config).get('heartbeat_seconds',240)
        if type(v) is int and 120<=v<=1800:return v
    except (OSError,ValueError,TypeError):pass
    return 240
