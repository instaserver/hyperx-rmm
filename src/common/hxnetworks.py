#!/usr/bin/env python3
"""Change the administrator and agent networks after setup.

The setup wizard writes the networks into several settings files and into the Advanced configuration of the
HyperX RMM proxy host in Nginx Proxy Manager. This module changes all of them together, then restarts the
services that read them. It runs as root, either from the console or from Settings → Networks (Update Center
starts it in its own systemd unit, because the change restarts Update Center too).

  hyperx-rmm-networks show
  hyperx-rmm-networks publish     render the proxy host's locations again with the current networks (run by upgrades,
                                  so locations that are new in a release, such as /api/v1, reach Nginx Proxy Manager)
  hyperx-rmm-networks set --admin "172.16.10.0/24 172.16.20.0/24" [--agents "172.16.10.0/24"]
  hyperx-rmm-networks portal "0.0.0.0/0 ::/0"   who may reach the client portal (/portal/); --admin-only goes back to
                                                the administrator networks. Only /portal/ changes; the console does not.

Only the console command can fix a lockout: the web page refuses a change that would shut out the browser using it.
"""
import argparse, ipaddress, json, os, pathlib, re, secrets, subprocess, sys, tempfile, time

ETC = pathlib.Path(os.environ.get('HXRMM_ETC', '/etc/hyperx-rmm'))
VAR = pathlib.Path(os.environ.get('HXRMM_VAR', '/var/lib/hyperx-rmm'))
OPT = pathlib.Path(os.environ.get('HXRMM_OPT', '/opt/hyperx-rmm'))
JOBS = VAR / 'update-center' / 'networks'
PRIVATE = tuple(ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'))
ADMIN_LIMIT, AGENT_LIMIT = 8, 32
# Long-running services that read the networks when they start. Timers and stopped services are left alone.
SERVICES = ('hxops-identity.service', 'hyperx-rmm-ops.service', 'hxcommand.service', 'hxremote-native.service',
            'hxagent-release.service', 'hxproxmox.service', 'hxupdate-center.service', 'hxportal.service')


class Invalid(ValueError):
    pass


def networks(value, what, limit):
    """A list of private IPv4 networks from text (commas, spaces or new lines) or a list."""
    items = value if isinstance(value, list) else re.split(r'[\s,]+', str(value or ''))
    items = [str(x).strip() for x in items if str(x).strip()]
    if not 1 <= len(items) <= limit:
        raise Invalid(f'{what}: enter 1 to {limit} networks, such as 172.16.10.0/24')
    out = []
    for x in items:
        try:
            n = ipaddress.IPv4Network(x, strict=True)
        except ValueError:
            raise Invalid(f'{what}: {x} is not a network such as 172.16.10.0/24') from None
        if not any(n.subnet_of(p) for p in PRIVATE):
            raise Invalid(f'{what}: {x} is not a private network')
        if str(n) not in out:
            out.append(str(n))
    return out


def covers(nets, address):
    """True when the IPv4 address is inside one of the networks."""
    try:
        a = ipaddress.IPv4Address(address)
    except ValueError:
        return False
    return any(a in ipaddress.IPv4Network(n) for n in nets)


def read(path):
    return json.loads(pathlib.Path(path).read_text())


def current(etc=ETC):
    s = read(etc / 'rmm.json')
    try:
        agents = read(etc / 'agent-release' / 'server.json')['allowed_networks']
    except (OSError, ValueError, KeyError):
        agents = list(s['admin_networks'])
    return {'admin': list(s['admin_networks']), 'agents': list(agents)}


def rewrite(path, change):
    """Load a JSON settings file, change it, and write it back with the same owner, group and mode."""
    path = pathlib.Path(path)
    st = path.stat()
    obj = read(path)
    change(obj)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.' + path.name + '.')
    try:
        with os.fdopen(fd, 'w') as f:
            json.dump(obj, f, indent=2)
            f.write('\n')
            f.flush()
            if os.geteuid() == 0:
                os.fchown(f.fileno(), st.st_uid, st.st_gid)
            os.fchmod(f.fileno(), st.st_mode & 0o7777)
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        pathlib.Path(tmp).unlink(missing_ok=True)
        raise


def settings_files(etc, admin, agents):
    """(path, change) for every settings file that holds the networks. Missing optional files are skipped."""
    def key(k, v):
        return lambda o: o.__setitem__(k, v)
    return [(etc / 'rmm.json', key('admin_networks', admin)),
            (etc / 'identity' / 'private-console.json', key('admin_ipv4', admin)),
            (etc / 'update-center' / 'private-console.json', key('admin_ipv4', admin)),
            (etc / 'remote' / 'private-console.json', key('admin_ipv4', admin)),
            (etc / 'ops-access' / 'admin-access.json', key('admin_ipv4', admin)),
            (etc / 'agent-release' / 'server.json', key('allowed_networks', agents))]


def npm_client(etc=ETC, opt=OPT):
    sys.path.insert(0, str(opt / 'setup'))
    import npm_api
    creds = read(etc / 'npm' / 'admin.json')
    c = npm_api.Client()
    try:
        c.login(creds['email'], creds['password'])
    except npm_api.NPMError as e:
        raise RuntimeError(f'{e}. If you changed the Nginx Proxy Manager login, put the new one in '
                           f'{etc / "npm" / "admin.json"}.') from None
    return c


def publish_proxy(admin, agents, etc=ETC, opt=OPT, client=None):
    """Re-render the proxy host's Advanced configuration with the new networks. Nothing else on it changes."""
    sys.path.insert(0, str(opt / 'setup'))
    import npm_api
    s = read(etc / 'rmm.json')
    host = s['ops_url'].split('://', 1)[-1].strip('/')
    advanced = npm_api.render(opt / 'npm-templates', host, s.get('bind', '127.0.0.1'), admin, agents, s.get('portal_networks') or None)
    c = client or npm_client(etc, opt)
    old = c.find_host(host)
    if not old:
        raise RuntimeError(f'Nginx Proxy Manager has no proxy host for {host}')
    c.call('PUT', f'/nginx/proxy-hosts/{old["id"]}', {'advanced_config': advanced}, timeout=60)
    meta = (c.call('GET', f'/nginx/proxy-hosts/{old["id"]}') or {}).get('meta') or {}
    if meta.get('nginx_online') is False:
        c.call('PUT', f'/nginx/proxy-hosts/{old["id"]}', {'advanced_config': old.get('advanced_config', '')}, timeout=60)
        raise RuntimeError('Nginx rejected the configuration, so nothing was changed: ' + str(meta.get('nginx_err', ''))[:300])


PORTAL_LIMIT = 32


def portal_networks(value):
    """HX PORTAL 1.0: networks for the client portal (IPv4 or IPv6, public too; 0.0.0.0/0 and ::/0 mean anywhere)."""
    items = value if isinstance(value, list) else re.split(r'[\s,]+', str(value or ''))
    items = [str(x).strip() for x in items if str(x).strip()]
    if not 1 <= len(items) <= PORTAL_LIMIT:
        raise Invalid(f'Portal networks: enter 1 to {PORTAL_LIMIT} networks, such as 0.0.0.0/0 or 198.51.100.0/24')
    out = []
    for x in items:
        try:
            n = ipaddress.ip_network(x, strict=True)
        except ValueError:
            raise Invalid(f'Portal networks: {x} is not a network such as 198.51.100.0/24') from None
        if str(n) not in out:
            out.append(str(n))
    return out


def apply_portal(nets, etc=ETC, opt=OPT, client=None, step=print, runner=subprocess.run):
    """Change who may reach the client portal: the proxy rule for /portal/ first, then rmm.json, then the portal
    service. nets: a list from portal_networks(), or [] for the administrator networks."""
    s = read(etc / 'rmm.json')
    old = s.get('portal_networks') or []
    step('Update the proxy rules in Nginx Proxy Manager')
    rewrite(etc / 'rmm.json', lambda o: o.__setitem__('portal_networks', nets))
    try:
        c = current(etc)
        publish_proxy(c['admin'], c['agents'], etc, opt, client)
    except Exception:
        rewrite(etc / 'rmm.json', lambda o: o.__setitem__('portal_networks', old))
        raise
    step('Restart the client portal')
    runner(['systemctl', 'try-restart', 'hxportal.service'], check=True, capture_output=True, timeout=60)
    return nets


def restart(services=SERVICES):
    # try-restart leaves stopped services stopped (Proxmox is optional).
    subprocess.run(['systemctl', 'try-restart', *services], check=True, capture_output=True, timeout=180)


def apply(admin, agents, etc=ETC, opt=OPT, client=None, step=print, restart_services=restart):
    """Change everything, in an order where a failure leaves the old networks working."""
    admin = networks(admin, 'Administrator networks', ADMIN_LIMIT)
    agents = networks(agents, 'Agent networks', AGENT_LIMIT)
    step('Update the proxy rules in Nginx Proxy Manager')
    publish_proxy(admin, agents, etc, opt, client)
    step('Save the settings')
    for path, change in settings_files(etc, admin, agents):
        if path.exists():
            rewrite(path, change)
    step('Restart the HyperX RMM services')
    restart_services()
    return {'admin': admin, 'agents': agents}


# ------------------------------------------------------------------------------------------- jobs from Update Center

def job_path(job_id, var=VAR):
    if not re.fullmatch(r'[0-9a-f]{16}', job_id or ''):
        raise Invalid('Invalid job')
    return (var / 'update-center' / 'networks') / (job_id + '.json')


def save_job(path, job):
    tmp = path.with_name(path.name + '.tmp')
    tmp.write_text(json.dumps(job, indent=2))
    os.chmod(tmp, 0o600)
    tmp.replace(path)


def latest_job(var=VAR):
    d = var / 'update-center' / 'networks'
    try:
        files = sorted(d.glob('*.json'), key=lambda p: p.stat().st_mtime, reverse=True)
        return read(files[0]) if files else None
    except (OSError, ValueError):
        return None


def start_job(admin, agents, operator, client, var=VAR, launch=None, check_client=True):
    """Called by Update Center: record the request and run it in its own systemd unit. check_client is False for a
    browser that came through the Cloudflare Tunnel, which these networks do not decide on."""
    admin = networks(admin, 'Administrator networks', ADMIN_LIMIT)
    agents = networks(agents, 'Agent networks', AGENT_LIMIT)
    if check_client and not covers(admin, client):
        raise Invalid(f'Your computer ({client}) is not in these administrator networks, so you would be locked out. '
                      f'Add its network, or make this change on the server with hyperx-rmm-networks.')
    running = latest_job(var)
    if running and running.get('state') in ('queued', 'running') and time.time() - running.get('created', 0) < 600:
        raise Invalid('A network change is already running')
    d = var / 'update-center' / 'networks'
    d.mkdir(mode=0o700, parents=True, exist_ok=True)
    for old in sorted(d.glob('*.json'), key=lambda p: p.stat().st_mtime)[:-10]:
        old.unlink(missing_ok=True)
    job_id = secrets.token_hex(8)
    job = {'id': job_id, 'state': 'queued', 'created': time.time(), 'operator': operator, 'client': client,
           'admin': admin, 'agents': agents, 'steps': [], 'error': ''}
    path = job_path(job_id, var)
    save_job(path, job)
    cmd = ['systemd-run', '--quiet', '--collect', '--unit=hyperx-rmm-networks-' + job_id,
           '--description=HyperX RMM network change', '/usr/bin/python3', '-I', str(OPT / 'common' / 'hxnetworks.py'),
           'run', job_id]
    r = (launch or subprocess.run)(cmd, capture_output=True, text=True, timeout=60)
    if r.returncode:
        path.unlink(missing_ok=True)
        raise RuntimeError('Could not start the network change: ' + (r.stderr or r.stdout)[-300:])
    return job


def run_job(job_id, **kw):
    path = job_path(job_id, kw.pop('var', VAR))
    job = read(path)
    job['state'] = 'running'
    save_job(path, job)

    def step(text):
        job['steps'].append(text)
        save_job(path, job)
    try:
        apply(job['admin'], job['agents'], step=step, **kw)
        job['state'] = 'done'
    except Exception as e:  # report every failure on the page
        job['state'] = 'failed'
        job['error'] = str(e)[:500]
    job['finished'] = time.time()
    save_job(path, job)
    return job


# ---------------------------------------------------------------------------------------------------- console

def main(argv=None):
    p = argparse.ArgumentParser(prog='hyperx-rmm-networks', description='Show or change the HyperX RMM networks.')
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('show', help='show the administrator and agent networks')
    sub.add_parser('publish', help='render the proxy host configuration again with the current networks')
    s = sub.add_parser('set', help='change the networks (also fixes a lockout)')
    s.add_argument('--admin', help='administrator networks, e.g. "172.16.10.0/24 172.16.20.0/24"')
    s.add_argument('--agents', help='agent networks (unchanged when left out)')
    po = sub.add_parser('portal', help='who may reach the client portal (/portal/)')
    po.add_argument('networks', nargs='?', help='networks, e.g. "0.0.0.0/0 ::/0" for anywhere')
    po.add_argument('--admin-only', action='store_true', help='only the administrator networks (the default)')
    r = sub.add_parser('run', help=argparse.SUPPRESS)
    r.add_argument('job')
    a = p.parse_args(argv)
    if os.geteuid() != 0:
        sys.exit('Run as root.')
    if a.cmd == 'show':
        c = current()
        print('Administrator networks: ' + ' '.join(c['admin']))
        print('Agent networks:         ' + ' '.join(c['agents']))
        print('Client portal:          ' + (' '.join(read(ETC / 'rmm.json').get('portal_networks') or []) or 'administrator networks'))
        return 0
    if a.cmd == 'portal':
        if bool(a.networks) == bool(a.admin_only):
            p.error('give the networks, or --admin-only')
        try:
            nets = [] if a.admin_only else portal_networks(a.networks)
            apply_portal(nets, step=lambda t: print('• ' + t))
        except (Invalid, RuntimeError) as e:
            sys.exit(str(e))
        print('Client portal: ' + (' '.join(nets) or 'administrator networks only'))
        return 0
    if a.cmd == 'run':
        return 0 if run_job(a.job)['state'] == 'done' else 1
    if a.cmd == 'publish':
        c = current()
        for attempt in range(6):   # right after an upgrade Nginx Proxy Manager may still be starting
            try:
                publish_proxy(c['admin'], c['agents'])
                print('Nginx Proxy Manager: proxy host locations updated')
                return 0
            except (OSError, RuntimeError, ValueError) as e:
                why = str(e)[:300]
                time.sleep(10 if attempt < 5 else 0)
        sys.exit('Nginx Proxy Manager not updated: ' + why + '. Run hyperx-rmm-networks publish again later.')
    if not a.admin and not a.agents:
        p.error('give --admin, --agents or both')
    c = current()
    try:
        done = apply(a.admin or c['admin'], a.agents or c['agents'], step=lambda t: print('• ' + t))
    except (Invalid, RuntimeError) as e:
        sys.exit(str(e))
    print('Administrator networks: ' + ' '.join(done['admin']))
    print('Agent networks:         ' + ' '.join(done['agents']))
    return 0


if __name__ == '__main__':
    sys.exit(main())
