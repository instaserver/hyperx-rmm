"""HX SSL AUTOMATION 1.0.0: Certificate Management. Issues, renews, installs, discovers and scans SSL/TLS certificates.

Lives in the Remote broker (hxremote-native), next to Remote tools, and reaches devices on the same two
already-authorised paths with the same runner, so agents need no update:
  * Linux: certificates_linux.py over the managed root SSH trust (nginx, Apache, HAProxy, lighttpd, Postfix, Dovecot,
    Proxmox VE, Cockpit, plain files; HTTP-01 files in a web root; the internal CA in the system trust store).
  * Windows: certificates_windows.ps1 through the agent's signed PowerShell channel, as SYSTEM (IIS bindings, the
    Remote Desktop listener, the LocalMachine certificate stores, PFX/PEM files; HTTP-01 files; the Root store;
    requests to a Windows Server CA from a domain-joined device).
The browser never sends code: it names an action from a fixed list, and its arguments are data for the device program.

Issuing
  ACME (Let's Encrypt, Google Trust Services, ZeroSSL, DigiCert, Sectigo, GlobalSign and the others in
  hxcerts.DIRECTORIES, any RFC 8555 CA) through hxacme, with DNS-01 (hxdns) or HTTP-01 (a file in a device's web
  root); the internal CA and imported certificates through hxcerts; a Windows Server CA (Active Directory Certificate
  Services) through a domain-joined Windows device, which submits the server's CSR with a template and, when a CA
  manager must approve it, asks again every round; a CSR for a commercial CA that is completed with the CA's answer.
  Every issue makes a new private key. Issuing runs in the background; the page shows its state.

By itself, every 5 minutes (one round):
  * renews ACME, internal CA and Windows Server CA certificates that expire within their renew days (a failure is retried after 1, 3, 6,
    12 and then every 24 hours) and installs the new certificate on every place in its list;
  * installs the current certificate where an earlier install failed or the device was offline (every
    deploy_retry_minutes);
  * scans SSL endpoints that are due (scan_hours) and, when auto_discover is on, discovers certificates on up to
    discover_per_round online devices that are due (discover_days).
Notifications for expiring certificates and failed renewals come from hxcerts.py alerts (hyperx-rmm-certs.timer).

Permissions (hxrbac)
  certs           see Certificate Management (Read-only sees it too)
  certs.manage    issue, renew, import, revoke; ACME accounts, DNS providers, the internal CA, scans, settings (server)
  certs.deploy    install certificates on a device, discover certificates on it, trust the internal CA there (device)
  certs.keys      export a private key (PEM or PFX); each export is written to the audit log first (server)
  Administrator   delete a managed certificate, delete the internal CA
  certs.manage, certs.deploy and certs.keys can need four-eyes approval.

Routes (prefix /updates/remote/certs/api/): see routes() below.
"""
import asyncio, base64, json, logging, os, pathlib, re, secrets, time
from aiohttp import web
import device_tools
import win_seal  # HX SEALED HAND-OVER 1.0
from device_tools import Refused, need
import hxcerts, hxacme, hxdns, hxsslscan

MARK = 'HX SSL AUTOMATION 1.0.0'
APP = pathlib.Path(__file__).resolve().parent
DISABLED = pathlib.Path(os.environ.get('HX_CERTS_DISABLED', '/etc/hyperx-rmm/remote/certificates.disabled'))
LOG = logging.getLogger('hyperx-remote')
ROUND = 300
NAME = device_tools.NAME

# action -> (permission, platforms, seconds)
L, W, LW = ('linux',), ('windows',), ('linux', 'windows')
ACTIONS = {'discover': ('certs.deploy', LW, 240), 'deploy': ('certs.deploy', LW, 300), 'http01_put': ('certs.deploy', LW, 120),
           'http01_remove': ('certs.deploy', LW, 120), 'trust_ca': ('certs.deploy', LW, 180), 'untrust_ca': ('certs.deploy', LW, 180),
           'adcs_find': ('certs.manage', W, 120), 'adcs_test': ('certs.manage', W, 120), 'adcs_submit': ('certs.manage', W, 180),
           'adcs_retrieve': ('certs.manage', W, 120), 'adcs_revoke': ('certs.manage', W, 120)}
BUSY = ('issuing', 'deploying')
MAX_RAW = 512 * 1024


def program(kind, args):
    payload = base64.b64encode(json.dumps(args).encode()).decode()
    if kind == 'linux':
        src = (APP / 'certificates_linux.py').read_text()
        return ("exec /usr/bin/env python3 -I - <<'HXTOOLEOF'\n" + "HX_ARGS = '" + payload + "'\n" + src.rstrip('\n') + "\nHXTOOLEOF\n")
    # HX SEALED HAND-OVER 1.0: (script, sealed environment); the arguments never become script text.
    return win_seal.tool_program((APP / 'certificates_windows.ps1').read_text(), args)


def _err(e):
    return str(e)[:600]


class Certs(device_tools.Tools):
    OFF = 'Certificate automation is turned off on this server'

    def __init__(self, broker, g, lib):
        super().__init__(broker, g, lib)
        self.jobs = {}
        self.sleep = asyncio.sleep

    def disabled(self):
        return DISABLED.exists()

    def spec(self, args):
        return ACTIONS[args['action']]

    def label(self, args):
        return 'Certificates'

    def program(self, kind, args):
        return program(kind, args)

    async def device(self, host, action, operator, **args):
        return await self.run(host, dict(args, tool='certs', action=action), ACTIONS[action][2], operator)

    def devices(self):
        try:
            data, rows = self.lib.fleet(time.time())
        except Exception:
            return []
        return [{'name': r['name'], 'kind': r['kind']} for r in rows or () if r.get('kind') in ('linux', 'windows')]

    # ------------------------------------------------------------------ discovery
    async def discover(self, host, operator):
        try:
            d = await self.device(host, 'discover', operator)
        except Refused as e:
            await asyncio.to_thread(hxcerts.discovery_done, host, False, str(e))
            raise
        found = [f for f in d.get('found') or () if isinstance(f, dict)]
        n = await asyncio.to_thread(hxcerts.record_found, 'device', host, found)
        msg = '%d certificate%s found' % (n, '' if n == 1 else 's')
        await asyncio.to_thread(hxcerts.discovery_done, host, True, msg)
        return {'ok': True, 'message': msg, 'count': n, 'servers': d.get('servers') or [], 'sites': d.get('sites') or [],
                'inventory': await asyncio.to_thread(hxcerts.inventory, host)}

    # ------------------------------------------------------------------ installing
    async def deploy_target(self, t, operator):
        """Install the current certificate of t['cert'] at one place."""
        r = await asyncio.to_thread(hxcerts.get, t['cert'])
        need(r['pem'], 'No certificate has been issued yet')
        need(not r['revoked'], 'This certificate was revoked')
        kind = t['kind']
        platform = hxcerts.TARGETS[kind][1]
        dkind, why = self.kind(t['host'])
        need(dkind == platform, why or '%s needs a %s device' % (hxcerts.TARGETS[kind][0], platform.capitalize()))
        key = await asyncio.to_thread(hxcerts.private_key, t['cert'])
        args = {'target': kind, 'options': t['options'], 'name': r['name'], 'sha256': r['sha256']}
        if platform == 'linux':
            args.update(cert=r['pem'], chain=r['chain'], key=key)
            if t['options'].get('pfx_path'):
                pw = secrets.token_urlsafe(18)
                args['pfx'] = base64.b64encode(await asyncio.to_thread(hxcerts.pkcs12, r['pem'], r['chain'], key, pw, r['name'], False)).decode()
                args['pfx_password'] = pw
        else:
            pw = secrets.token_urlsafe(18)
            args['pfx'] = base64.b64encode(await asyncio.to_thread(hxcerts.pkcs12, r['pem'], r['chain'], key, pw, 'HyperX ' + r['name'])).decode()
            args['password'] = pw
            if kind == 'winfile':
                args.update(cert=r['pem'], chain=r['chain'], key=key)
        try:
            answer = await self.device(t['host'], 'deploy', operator, **args)
        except Refused as e:
            await asyncio.to_thread(hxcerts.deployed, t['id'], False, str(e), '', operator or 'system')
            raise
        msg = str(answer.get('message') or 'Installed')[:400]
        ok = answer.get('sha256', '').upper() == r['sha256']
        await asyncio.to_thread(hxcerts.deployed, t['id'], ok, msg if ok else msg + ' (the device reports a different certificate)', r['sha256'] if ok else '',
                                operator or 'system')
        need(ok, 'The device reports a different certificate after installing: ' + msg)
        return {'ok': True, 'message': msg, 'steps': answer.get('steps') or []}

    async def deploy_all(self, cid, operator, only_due=False):
        done, failed = 0, []
        for t in await asyncio.to_thread(hxcerts.targets_of, cid):
            r = await asyncio.to_thread(hxcerts.get, cid)
            if only_due and t['deployed_sha256'] == r['sha256']:
                continue
            try:
                await self.deploy_target(t, operator)
                done += 1
            except (Refused, hxcerts.Error) as e:
                failed.append('%s: %s' % (t['host'], str(e)[:160]))
        return done, failed

    # ------------------------------------------------------------------ issuing
    def start(self, cid, operator, coro_factory):
        """Run one issue job in the background (one per certificate)."""
        old = self.jobs.get(cid)
        need(not old or old.done(), 'This certificate is already being issued')

        async def job():
            try:
                await coro_factory()
            except (Refused, hxcerts.Error) as e:
                await asyncio.to_thread(hxcerts.failed, cid, _err(e), operator or 'system')
                LOG.warning('Certificate %s failed: %s', cid, _err(e)[:200])
            except Exception as e:   # never leave a certificate in "issuing"
                await asyncio.to_thread(hxcerts.failed, cid, 'Unexpected error: %s' % type(e).__name__, operator or 'system')
                LOG.exception('Certificate %s failed', cid)
            finally:
                self.jobs.pop(cid, None)
        self.jobs[cid] = asyncio.get_running_loop().create_task(job())
        return self.jobs[cid]

    async def issue(self, cid, operator):
        r = await asyncio.to_thread(hxcerts.get, cid)
        src = r['source']
        need(src in ('acme', 'ca', 'adcs', 'csr'), 'Imported certificates are renewed by importing the new one')
        await asyncio.to_thread(hxcerts.set_state, cid, 'issuing', 'Issuing…', operator, 'issue', 'Started by ' + (operator or 'system'))
        if src == 'csr':
            key = await asyncio.to_thread(hxcerts.new_key, r['key_type'])
            der = await asyncio.to_thread(hxcerts.csr, key, json.loads(r['domains']))
            await asyncio.to_thread(hxcerts.set_pending, cid, key, None, hxcerts.csr_pem(der), 'waiting_csr',
                                    'Send the CSR to your certificate authority, then paste the certificate it sends with Complete')
            return
        if src == 'ca':
            await asyncio.to_thread(hxcerts.ca_issue, cid, operator or 'system')
        elif src == 'adcs':
            await self.adcs_issue(cid, operator)
        else:
            await self.acme(cid, operator)
        await self.after_issue(cid, operator)

    async def after_issue(self, cid, operator):
        r = await asyncio.to_thread(hxcerts.get, cid)
        if r['state'] != 'issued' or not r['auto_deploy']:
            return
        if not await asyncio.to_thread(hxcerts.targets_of, cid):
            return
        await asyncio.to_thread(hxcerts.set_state, cid, 'deploying', 'Installing on its devices…')
        done, failed = await self.deploy_all(cid, operator)
        msg = 'Valid until %s; installed on %d place%s' % (hxcerts._date(r['not_after']), done, '' if done == 1 else 's')
        if failed:
            msg += '; %d failed (tried again later): %s' % (len(failed), '; '.join(failed)[:300])
        await asyncio.to_thread(hxcerts.set_state, cid, 'issued', msg)

    # ------------------------------------------------------------------ Windows Server CA
    async def adcs_issue(self, cid, operator):
        """A new key and CSR here; the domain-joined device sends the CSR to the CA with the certificate's template."""
        r = await asyncio.to_thread(hxcerts.get, cid)
        chal = json.loads(r['challenge'] or '{}')
        conn = await asyncio.to_thread(hxcerts.adcs_get, chal.get('adcs'))
        key = await asyncio.to_thread(hxcerts.new_key, r['key_type'])
        der = await asyncio.to_thread(hxcerts.csr, key, json.loads(r['domains']))
        await asyncio.to_thread(hxcerts.set_pending, cid, key, {'adcs': conn['id'], 'started': time.time()}, None, 'issuing',
                                'Sending the request to %s through %s…' % (conn['config'], conn['host']))
        answer = await self.device(conn['host'], 'adcs_submit', operator, config=conn['config'], template=chal['template'], csr=hxcerts.csr_pem(der))
        await self.adcs_answer(cid, conn, answer, operator)

    async def adcs_answer(self, cid, conn, answer, operator):
        disp = answer.get('disposition')
        rid = answer.get('request_id') if type(answer.get('request_id')) is int else None
        if disp == 'issued':
            chain = answer.get('chain') if isinstance(answer.get('chain'), list) else []
            await asyncio.to_thread(hxcerts.adcs_issued, cid, [str(answer.get('cert') or '')] + [str(x) for x in chain], operator or 'system')
            return 'issued'
        if disp == 'pending':
            pending = await asyncio.to_thread(hxcerts.pending_of, cid)
            first = pending.get('request_id') != rid
            pending.update({'adcs': conn['id'], 'request_id': rid})
            pending.setdefault('since', time.time())
            msg = 'Request %s waits for a CA manager to issue it on %s; HyperX RMM checks again every few minutes' % (rid, conn['config'])
            await asyncio.to_thread(hxcerts.set_pending, cid, None, pending, None, 'waiting_approval', msg)
            if first:
                await asyncio.to_thread(hxcerts.set_state, cid, 'waiting_approval', msg, operator or 'system', 'waiting', 'Request %s is pending on %s' % (rid, conn['config']))
            return 'pending'
        why = str(answer.get('message') or '').strip() or 'no reason given'
        raise hxcerts.Error('%s did not issue the certificate (request %s %s, %s): %s' % (conn['config'], rid, disp or 'failed', answer.get('status') or '', why))

    async def adcs_check(self, cid, operator='system'):
        """A request that waits for approval: ask the CA again (skipped while the device is offline)."""
        r = await asyncio.to_thread(hxcerts.get, cid)
        pending = await asyncio.to_thread(hxcerts.pending_of, cid)
        conn = await asyncio.to_thread(hxcerts.adcs_get, pending.get('adcs'))
        kind, why = self.kind(conn['host'])
        if why or r['state'] != 'waiting_approval' or not pending.get('request_id'):
            return 'skipped'
        answer = await self.device(conn['host'], 'adcs_retrieve', operator, config=conn['config'], request_id=pending['request_id'])
        out = await self.adcs_answer(cid, conn, answer, operator)
        if out == 'issued':
            await self.after_issue(cid, operator)
        return out

    def _acme_client(self, acct):
        return hxacme.Client(acct['directory'], acct['key'], acct['kid'], acct['trust_pem'])

    def _order(self, cid, acct, chal):
        """Phase 1 (thread): account, new key, order, and the challenges to publish."""
        r = hxcerts.get(cid)
        domains = json.loads(r['domains'])
        with self._acme_client(acct) as c:
            if not acct['kid']:
                kid = c.register(acct['email'], acct['eab_kid'], acct['eab_hmac'])
                hxcerts.account_registered(acct['id'], kid)
            order_url, order = c.new_order(domains)
            want = chal['type']
            auths = []
            for url in order.get('authorizations') or ():
                a = c.get(url)
                if a.get('status') == 'valid':
                    continue
                ch = next((x for x in a.get('challenges') or () if x.get('type') == want), None)
                need(ch, 'The certificate authority does not offer %s for %s' % (want, (a.get('identifier') or {}).get('value')))
                ident = (a.get('identifier') or {}).get('value', '')
                auths.append({'domain': ident, 'url': url, 'challenge': ch['url'], 'token': ch['token'], 'keyauth': c.key_authorization(ch['token'])})
        key = hxcerts.new_key(r['key_type'])
        pending = {'order_url': order_url, 'finalize': order.get('finalize'), 'auths': auths, 'type': want, 'started': time.time()}
        hxcerts.set_pending(cid, key, pending)
        return pending

    def _finish(self, cid, acct, pending, operator):
        """Phase 3 (thread): answer the challenges, wait, finalize, download, store."""
        r = hxcerts.get(cid)
        domains = json.loads(r['domains'])
        key = hxcerts.private_key(cid, pending=True)
        with self._acme_client(acct) as c:
            for a in pending['auths']:
                c.respond(a['challenge'])
            for a in pending['auths']:
                c.wait(a['url'], ('valid',), timeout=240, what='Validation of ' + a['domain'])
            order = c.wait(pending['order_url'], ('ready', 'valid'), timeout=120)
            if order.get('status') == 'ready':
                order = c.finalize(order, hxcerts.csr(key, domains), pending['order_url'])
            certs = c.download(order['certificate'])
        leaf, chain = certs[0], certs[1:]
        hxcerts.install(cid, leaf, chain, key, operator or 'system')

    def records(self, pending, provider=None):
        out = {}
        for a in pending['auths']:
            name = '_acme-challenge.' + (a['domain'][2:] if a['domain'].startswith('*.') else a['domain'])
            out.setdefault(name, []).append(hxacme.dns_value(a['keyauth']))
        return out

    async def acme(self, cid, operator, resume=False):
        r = await asyncio.to_thread(hxcerts.get, cid)
        acct = await asyncio.to_thread(hxcerts.account, r['account'])
        chal = json.loads(r['challenge'])
        s = await asyncio.to_thread(hxcerts.settings)
        if resume:
            pending = await asyncio.to_thread(hxcerts.pending_of, cid)
            need(pending.get('auths') is not None, 'Nothing is waiting; select Renew now to start again')
            await asyncio.to_thread(self._finish, cid, acct, pending, operator)
            return
        pending = await asyncio.to_thread(self._order, cid, acct, chal)
        if not pending['auths']:
            await asyncio.to_thread(self._finish, cid, acct, pending, operator)
            return
        cleanup = []
        try:
            if chal['type'] == 'dns-01':
                p = await asyncio.to_thread(hxcerts.dns_provider, chal['dns'])
                prov = hxdns.Provider(p)
                recs = self.records(pending)
                if prov.manual():
                    rows = [{'name': n, 'value': v} for n, vals in recs.items() for v in vals]
                    pending['records'] = rows
                    await asyncio.to_thread(hxcerts.set_pending, cid, None, pending, None, 'waiting_dns',
                                            'Add the TXT record%s shown, then select Continue' % ('' if len(rows) == 1 else 's'))
                    await asyncio.to_thread(hxcerts.set_state, cid, 'waiting_dns', 'Add the TXT record%s shown, then select Continue' %
                                            ('' if len(rows) == 1 else 's'), operator, 'waiting', 'Waiting for %d TXT record%s' % (len(rows), '' if len(rows) == 1 else 's'))
                    return
                for name, vals in recs.items():
                    handle = await asyncio.to_thread(prov.set, name, vals)
                    cleanup.append(('dns', prov, name, handle))
                await asyncio.to_thread(hxcerts.set_state, cid, 'issuing', 'Waiting for the TXT record%s to be visible…' % ('' if len(recs) == 1 else 's'))
                checks = [(prov.where(n), v) for n, vals in recs.items() for v in vals]
                await asyncio.to_thread(hxdns.wait_for, checks, s['resolvers'], s['dns_wait'])
            else:
                for a in pending['auths']:
                    await self.device(chal['host'], 'http01_put', operator, webroot=chal['webroot'], token=a['token'], content=a['keyauth'])
                    cleanup.append(('http', chal['host'], chal['webroot'], a['token']))
            await asyncio.to_thread(hxcerts.set_state, cid, 'issuing', 'The certificate authority is checking the names…')
            await asyncio.to_thread(self._finish, cid, acct, pending, operator)
        finally:
            for item in cleanup:
                try:
                    if item[0] == 'dns':
                        await asyncio.to_thread(item[1].clear, item[2], item[3])
                    else:
                        await self.device(item[1], 'http01_remove', operator, webroot=item[2], token=item[3])
                except Exception:
                    pass

    async def resume(self, cid, operator, force=False):
        """Manual DNS: the TXT records were added; check them and go on."""
        r = await asyncio.to_thread(hxcerts.get, cid)
        need(r['state'] == 'waiting_dns', 'This certificate is not waiting for DNS records')
        pending = await asyncio.to_thread(hxcerts.pending_of, cid)
        s = await asyncio.to_thread(hxcerts.settings)
        if not force:
            missing = []
            for rec in pending.get('records') or ():
                got = await asyncio.to_thread(hxdns.txt_lookup, rec['name'], s['resolvers'])
                if got is not None and rec['value'] not in got:
                    missing.append(rec['name'])
            need(not missing, 'Not visible in DNS yet: %s. Wait a few minutes (or select Continue anyway)' % ', '.join(sorted(set(missing))))
        await asyncio.to_thread(hxcerts.set_state, cid, 'issuing', 'The certificate authority is checking the names…', operator, 'issue', 'Continued')

        async def go():
            await self.acme(cid, operator, resume=True)
            await self.after_issue(cid, operator)
        self.start(cid, operator, go)

    async def revoke(self, cid, reason, operator):
        r = await asyncio.to_thread(hxcerts.get, cid)
        need(r['pem'] and not r['revoked'], 'Nothing to revoke')
        reasons = {'unspecified': 0, 'keyCompromise': 1, 'superseded': 4, 'cessationOfOperation': 5}
        need(reason in reasons, 'Choose a reason')
        if r['source'] == 'acme':
            acct = await asyncio.to_thread(hxcerts.account, r['account'])

            def go():
                with self._acme_client(acct) as c:
                    c.revoke(r['pem'], reasons[reason])
            await asyncio.to_thread(go)
        elif r['source'] == 'adcs':
            conn = await asyncio.to_thread(hxcerts.adcs_get, json.loads(r['challenge'] or '{}').get('adcs'))
            try:
                await self.device(conn['host'], 'adcs_revoke', operator, config=conn['config'], serial=r['serial'], reason=reasons[reason])
            except Refused as e:
                await asyncio.to_thread(hxcerts.revoked, cid, reason, operator)
                return {'ok': True, 'warning': True, 'message': 'Marked as revoked here, but %s refused (%s). Revoke serial number %s in the '
                                                                'Certification Authority console' % (conn['config'], _err(e)[:200], r['serial'])}
        await asyncio.to_thread(hxcerts.revoked, cid, reason, operator)
        return {'ok': True, 'message': 'Revoked' + (' at the certificate authority' if r['source'] in ('acme', 'adcs') else
                                                     ' (listed in the internal CA\'s CRL)' if r['source'] == 'ca' else ' here; also revoke it at your CA')}

    # ------------------------------------------------------------------ the automatic round
    async def round(self):
        if self.disabled():
            return {}
        out = {'renewed': 0, 'deployed': 0, 'scanned': 0, 'discovered': 0, 'approved': 0}
        for cid in (await asyncio.to_thread(hxcerts.adcs_waiting))[:10]:
            if cid in self.jobs:
                continue
            try:
                if await self.adcs_check(cid) == 'issued':
                    out['approved'] += 1
            except (Refused, hxcerts.Error) as e:
                await asyncio.to_thread(hxcerts.failed, cid, _err(e), 'system')
        for cid in (await asyncio.to_thread(hxcerts.due_renewals))[:3]:
            if cid in self.jobs:
                continue
            task = self.start(cid, 'system', lambda cid=cid: self.issue(cid, 'system'))
            await asyncio.wait([task], timeout=900)
            out['renewed'] += 1
        for t in (await asyncio.to_thread(hxcerts.due_targets))[:10]:
            if t['cert'] in self.jobs:
                continue
            kind, why = self.kind(t['host'])
            if why:
                continue
            try:
                await self.deploy_target(t, 'system')
                out['deployed'] += 1
            except (Refused, hxcerts.Error) as e:
                LOG.info('Certificate install host=%s failed: %s', t['host'], _err(e)[:200])
        s = await asyncio.to_thread(hxcerts.settings)
        for e in (await asyncio.to_thread(hxcerts.scans_due, s['scan_hours']))[:20]:
            await self.scan(e)
            out['scanned'] += 1
        if s['auto_discover']:
            n = 0
            for d in self.devices():
                if n >= s['discover_per_round']:
                    break
                kind, why = self.kind(d['name'])
                if why or not await asyncio.to_thread(hxcerts.discovery_due, d['name'], s['discover_days']):
                    continue
                n += 1
                try:
                    await self.discover(d['name'], 'system')
                    out['discovered'] += 1
                except (Refused, hxcerts.Error) as e:
                    LOG.info('Certificate discovery host=%s failed: %s', d['name'], _err(e)[:200])
        return out

    async def scan(self, e):
        try:
            found = await asyncio.to_thread(hxsslscan.scan, e)
            n = await asyncio.to_thread(hxcerts.record_found, 'scan', 'scan:%d' % e['id'], found)
            msg = '%d TLS endpoint%s found' % (n, '' if n == 1 else 's')
        except Exception as ex:
            msg = 'Scan failed: %s' % type(ex).__name__
        await asyncio.to_thread(hxcerts.endpoint_scanned, e['id'], msg)
        return msg

    async def loop(self, app):
        try:
            await asyncio.to_thread(hxcerts.interrupted)
        except Exception:
            pass
        await asyncio.sleep(90)
        while True:
            try:
                await self.round()
            except Exception as e:   # never stop the loop; the next round tries again
                LOG.warning('Certificate round failed: %s', type(e).__name__)
            await asyncio.sleep(ROUND)


def routes(app, prefix, broker, g, lib):
    import hxrbac
    certs = Certs(broker, g, lib)
    p = prefix + 'certs/api/'
    headers = {'Cache-Control': 'no-store'}

    def operator(r):
        return broker.session(r)[1][1]

    def session(r):
        return g['ops_identity'](r.headers)

    def fail(e, status=400):
        return web.json_response({'error': _err(e)}, status=status, headers=headers)

    def ok(d):
        return web.json_response(d, headers=headers)

    def may_view(s):
        return hxrbac.is_admin(s) or hxrbac.read_only(s) or hxrbac.can(s, 'certs') or hxrbac.can(s, 'certs.manage')

    def handler(fn, raw=False):
        async def h(r):
            try:
                if r.method == 'GET':
                    need(may_view(session(r)), 'Your role does not include Certificates')
                    d = dict(r.query)
                elif raw:
                    need(r.content_length is None or r.content_length <= MAX_RAW, 'Too large')
                    body = await r.content.read(MAX_RAW + 1)
                    need(len(body) <= MAX_RAW, 'Too large')
                    try:
                        d = json.loads(body)
                    except ValueError:
                        raise Refused('Invalid JSON')
                else:
                    d = await device_tools.json_body(r)
                need(isinstance(d, dict), 'Invalid request')
                out = await fn(r, d)
                return out if isinstance(out, web.StreamResponse) else ok(out)
            except (Refused, hxcerts.Error) as e:
                return fail(e)
        return h

    def num(d, k='id'):
        v = d.get(k)
        if isinstance(v, str) and v.isdigit():
            v = int(v)
        need(type(v) is int, 'Invalid request')
        return v

    def host_of(d):
        h = d.get('host')
        need(isinstance(h, str) and NAME.fullmatch(h), 'Invalid device')
        return h

    # ---------------------------------------------------------------- reading
    async def overview(r, d):
        s = session(r)

        def read():
            return {'summary': hxcerts.summary(), 'certs': hxcerts.listing(), 'accounts': hxcerts.accounts(), 'dns': hxcerts.dns_list(), 'adcs': hxcerts.adcs_list(),
                    'ca': hxcerts.ca_info(), 'settings': hxcerts.settings(), 'endpoints': hxcerts.endpoints(), 'discoveries': hxcerts.discoveries()}
        out = await asyncio.to_thread(read)
        out.update({'devices': certs.devices(), 'disabled': certs.disabled(), 'busy': sorted(certs.jobs),
                    'can_manage': hxrbac.can(s, 'certs.manage'), 'can_deploy': hxrbac.can(s, 'certs.deploy'), 'can_keys': hxrbac.can(s, 'certs.keys'),
                    'is_admin': hxrbac.is_admin(s), 'directories': hxcerts.directories(),
                    'dns_kinds': hxcerts.DNS_KINDS, 'targets': {k: {'label': v[0], 'platform': v[1]} for k, v in hxcerts.TARGETS.items()},
                    'key_types': hxcerts.KEY_TYPES, 'sources': hxcerts.SOURCES})
        return out

    async def inventory(r, d):
        host = d.get('host')
        if host:
            need(NAME.fullmatch(host.upper()), 'Invalid device')
            host = host.upper()
        return {'inventory': await asyncio.to_thread(hxcerts.inventory, host)}

    async def cert(r, d):
        return await asyncio.to_thread(hxcerts.detail, num(d))

    async def download(r, d):
        fmt = d.get('fmt')
        if fmt in ('ca', 'crl'):
            info = await asyncio.to_thread(hxcerts.ca_info)
            need(info, 'There is no internal CA')
            body = info['pem'].encode() if fmt == 'ca' else (await asyncio.to_thread(hxcerts.crl)).encode()
            name = 'hyperx-internal-ca.crt' if fmt == 'ca' else 'hyperx-internal-ca.crl'
            ctype = 'application/x-pem-file'
        elif fmt == 'csr':
            row = await asyncio.to_thread(hxcerts.get, num(d))
            need(row['csr'], 'There is no CSR waiting')
            body, name, ctype = row['csr'].encode(), re.sub(r'[^A-Za-z0-9._-]+', '-', row['name']) + '.csr', 'application/pkcs10'
        else:
            need(fmt in ('cert', 'chain', 'fullchain'), 'Unknown format')
            name, body, ctype = await asyncio.to_thread(hxcerts.export, num(d), fmt)
        return web.Response(body=body, headers={'Content-Type': ctype, 'Content-Disposition': 'attachment; filename="%s"' % name, 'Cache-Control': 'no-store'})

    # ---------------------------------------------------------------- certificates
    async def create(r, d):
        cid = await asyncio.to_thread(hxcerts.create, d, operator(r))
        if d.get('issue_now', True):
            certs.start(cid, operator(r), lambda: certs.issue(cid, operator(r)))
        return {'ok': True, 'id': cid, 'message': 'Certificate added' + ('; issuing now' if d.get('issue_now', True) else '')}

    async def update(r, d):
        return await asyncio.to_thread(hxcerts.update, num(d), d, operator(r))

    async def issue(r, d):
        cid = num(d)
        row = await asyncio.to_thread(hxcerts.get, cid)
        need(row['state'] not in BUSY or cid not in certs.jobs, 'This certificate is already being issued')
        certs.start(cid, operator(r), lambda: certs.issue(cid, operator(r)))
        return {'ok': True, 'message': 'Issuing started'}

    async def resume(r, d):
        need(set(d) <= {'id', 'force'}, 'Unknown field')
        await certs.resume(num(d), operator(r), d.get('force') is True)
        return {'ok': True, 'message': 'Continuing'}

    async def import_(r, d):
        cid = await asyncio.to_thread(hxcerts.import_cert, d, operator(r))
        row = await asyncio.to_thread(hxcerts.get, cid)
        if row['auto_deploy'] and await asyncio.to_thread(hxcerts.targets_of, cid):
            certs.start(cid, operator(r), lambda: certs.after_issue(cid, operator(r)))
        return {'ok': True, 'id': cid, 'message': 'Certificate imported'}

    async def complete(r, d):
        need(set(d) <= {'id', 'cert'}, 'Unknown field')
        cid = num(d)
        out = await asyncio.to_thread(hxcerts.complete_csr, cid, d.get('cert'), operator(r))
        if out['auto_deploy'] and out['targets']:
            certs.start(cid, operator(r), lambda: certs.after_issue(cid, operator(r)))
        return out

    async def export(r, d):
        need(set(d) <= {'id', 'fmt', 'password'}, 'Unknown field')
        cid, fmt = num(d), d.get('fmt')
        need(fmt in ('key', 'pem', 'pfx', 'pfx-legacy'), 'Unknown format')
        row = await asyncio.to_thread(hxcerts.get, cid)
        import hxaudit
        logged = await asyncio.to_thread(hxaudit.record, 'remote', 'certs.keys.export', operator(r), r.headers.get('X-HX-Client', '')[:45],
                                         row['name'], 'ok', {'id': cid, 'format': fmt, 'sha256': row['sha256']}, True)
        need(isinstance(logged, int), 'The audit log did not confirm the export, so the key was not released')
        name, body, ctype = await asyncio.to_thread(hxcerts.export, cid, fmt, d.get('password') or '', True)
        return web.Response(body=body, headers={'Content-Type': ctype, 'Content-Disposition': 'attachment; filename="%s"' % name, 'Cache-Control': 'no-store'})

    async def revoke(r, d):
        need(set(d) <= {'id', 'reason'}, 'Unknown field')
        return await certs.revoke(num(d), d.get('reason'), operator(r))

    async def delete(r, d):
        cid = num(d)
        need(cid not in certs.jobs, 'Wait until issuing has finished')
        await asyncio.to_thread(hxcerts.delete, cid, operator(r))
        return {'ok': True}

    async def deploy_cert(r, d):
        """Install on every place in the list. The body names the hosts (the role must be allowed on all of them)."""
        cid = num(d)
        hosts = {t['host'] for t in await asyncio.to_thread(hxcerts.targets_of, cid)}
        need(hosts, 'Add a place to install the certificate first')
        need(isinstance(d.get('hosts'), list) and set(d['hosts']) == hosts, 'The device list changed; reload the page')
        need(cid not in certs.jobs, 'Wait until issuing has finished')
        done, failed = await certs.deploy_all(cid, operator(r))
        need(not failed or done, 'Not installed: ' + '; '.join(failed)[:500])
        return {'ok': True, 'message': 'Installed on %d place%s%s' % (done, '' if done == 1 else 's', ('; failed: ' + '; '.join(failed))[:500] if failed else '')}

    # ---------------------------------------------------------------- places (targets)
    async def target_add(r, d):
        need(set(d) <= {'id', 'host', 'kind', 'options', 'deploy'}, 'Unknown field')
        host = host_of(d).upper()
        kind = d.get('kind')
        need(kind in hxcerts.TARGETS, 'Choose where the certificate goes')
        dk = next((x['kind'] for x in certs.devices() if x['name'] == host), None)
        need(dk, 'Device not found in the device list')
        need(dk == hxcerts.TARGETS[kind][1], '%s needs a %s device' % (hxcerts.TARGETS[kind][0], hxcerts.TARGETS[kind][1].capitalize()))
        tid = await asyncio.to_thread(hxcerts.add_target, num(d), host, kind, d.get('options') or {}, operator(r))
        out = {'ok': True, 'id': tid, 'message': 'Added'}
        if d.get('deploy') is True:
            row = await asyncio.to_thread(hxcerts.get, num(d))
            if row['pem']:
                try:
                    res = await certs.deploy_target(await asyncio.to_thread(hxcerts.target, tid), operator(r))
                    out['message'] = 'Added and installed: ' + res['message']
                except (Refused, hxcerts.Error) as e:
                    out['message'] = 'Added, but installing failed: ' + _err(e)
                    out['warning'] = True
        return out

    async def target_delete(r, d):
        await asyncio.to_thread(hxcerts.remove_target, num(d), operator(r))
        return {'ok': True}

    async def target_deploy(r, d):
        t = await asyncio.to_thread(hxcerts.target, num(d))
        need(t['host'] == host_of(d).upper(), 'Invalid device')
        need(t['cert'] not in certs.jobs, 'Wait until issuing has finished')
        return await certs.deploy_target(t, operator(r))

    # ---------------------------------------------------------------- devices
    async def discover(r, d):
        need(set(d) <= {'host'}, 'Unknown field')
        return await certs.discover(host_of(d).upper(), operator(r))

    async def trust(r, d):
        need(set(d) <= {'host', 'remove'}, 'Unknown field')
        info = await asyncio.to_thread(hxcerts.ca_info)
        need(info, 'Create the internal CA first')
        action = 'untrust_ca' if d.get('remove') is True else 'trust_ca'
        res = await certs.device(host_of(d).upper(), action, operator(r), pem=info['pem'], name=info['name'], sha256=info['sha256'])
        return {'ok': True, 'message': res.get('message') or 'Done'}

    # ---------------------------------------------------------------- scans and inventory
    async def scan(r, d):
        eps = await asyncio.to_thread(hxcerts.endpoints)
        if d.get('id') is not None:
            eps = [e for e in eps if e['id'] == num(d)]
            need(eps, 'Scan target not found')
        need(eps, 'Add a scan target first')
        msgs = [await certs.scan(e) for e in eps[:50]]
        return {'ok': True, 'message': '; '.join(msgs)[:500]}

    async def endpoint_add(r, d):
        eid = await asyncio.to_thread(hxcerts.endpoint_add, d, operator(r))
        if d.get('target'):
            e = next(x for x in await asyncio.to_thread(hxcerts.endpoints) if x['id'] == eid)
            msg = await certs.scan(e)
            return {'ok': True, 'id': eid, 'message': 'Added; ' + msg}
        return {'ok': True, 'id': eid}

    async def endpoint_delete(r, d):
        await asyncio.to_thread(hxcerts.endpoint_delete, num(d), operator(r))
        return {'ok': True}

    async def inventory_delete(r, d):
        await asyncio.to_thread(hxcerts.inventory_delete, num(d))
        return {'ok': True}

    # ---------------------------------------------------------------- setup
    async def account_add(r, d):
        aid = await asyncio.to_thread(hxcerts.account_add, d, operator(r))
        acct = await asyncio.to_thread(hxcerts.account, aid)

        def reg():
            with certs._acme_client(acct) as c:
                return c.register(acct['email'], acct['eab_kid'], acct['eab_hmac']), c.terms()
        try:
            kid, terms = await asyncio.to_thread(reg)
        except hxcerts.Error:
            await asyncio.to_thread(hxcerts.account_delete, aid, operator(r))
            raise
        await asyncio.to_thread(hxcerts.account_registered, aid, kid)
        return {'ok': True, 'id': aid, 'message': 'Account registered' + ((' (terms: %s)' % terms) if terms else '')}

    async def account_delete(r, d):
        await asyncio.to_thread(hxcerts.account_delete, num(d), operator(r))
        return {'ok': True}

    async def dns_add(r, d):
        did = await asyncio.to_thread(hxcerts.dns_add, {k: v for k, v in d.items() if k != '_http'}, operator(r))
        p = await asyncio.to_thread(hxcerts.dns_provider, did)
        try:
            msg = await asyncio.to_thread(hxdns.Provider(p).test)
            await asyncio.to_thread(hxcerts.dns_tested, did, msg)
        except hxcerts.Error as e:
            await asyncio.to_thread(hxcerts.dns_tested, did, 'Failed: ' + _err(e))
            return {'ok': True, 'id': did, 'warning': True, 'message': 'Added, but the test failed: ' + _err(e)}
        return {'ok': True, 'id': did, 'message': 'Added. ' + msg}

    async def dns_test(r, d):
        need(set(d) <= {'id', 'name'}, 'Unknown field')
        p = await asyncio.to_thread(hxcerts.dns_provider, num(d))
        name = d.get('name')
        name = hxcerts.domain_of(name) if name else None
        try:
            msg = await asyncio.to_thread(hxdns.Provider(p).test, name)
        except hxcerts.Error as e:
            await asyncio.to_thread(hxcerts.dns_tested, p['id'], 'Failed: ' + _err(e))
            raise
        await asyncio.to_thread(hxcerts.dns_tested, p['id'], msg)
        return {'ok': True, 'message': msg}

    async def dns_delete(r, d):
        await asyncio.to_thread(hxcerts.dns_delete, num(d), operator(r))
        return {'ok': True}

    async def windows_host(d):
        host = host_of(d).upper()
        dk = next((x['kind'] for x in certs.devices() if x['name'] == host), None)
        need(dk, 'Device not found in the device list')
        need(dk == 'windows', 'Choose a Windows device that is joined to the domain')
        return host

    async def adcs_find(r, d):
        need(set(d) <= {'host'}, 'Unknown field')
        res = await certs.device(await windows_host(d), 'adcs_find', operator(r))
        cas = [{'config': str(x.get('config') or '')[:330], 'name': str(x.get('name') or '')[:64], 'host': str(x.get('host') or '')[:253],
                'templates': [str(t)[:64] for t in (x.get('templates') or ())][:200]} for x in res.get('cas') or () if isinstance(x, dict)]
        return {'ok': True, 'cas': cas, 'message': res.get('message') or ''}

    async def adcs_test_one(aid, op):
        conn = await asyncio.to_thread(hxcerts.adcs_get, aid)
        try:
            res = await certs.device(conn['host'], 'adcs_test', op, config=conn['config'])
        except (Refused, hxcerts.Error) as e:
            await asyncio.to_thread(hxcerts.adcs_tested, aid, 'Failed: ' + _err(e))
            raise
        templates = [str(t)[:64] for t in res.get('templates') or ()]
        msg = str(res.get('message') or 'Connected')[:200]
        if templates:
            msg += '; template %s is %s' % (conn['template'], 'published' if conn['template'].lower() in (t.lower() for t in templates) else
                                             'NOT published on this CA')
        await asyncio.to_thread(hxcerts.adcs_tested, aid, msg, templates)
        return msg

    async def adcs_add(r, d):
        need(set(d) <= {'name', 'host', 'config', 'template'}, 'Unknown field')
        d = dict(d, host=await windows_host(d))
        aid = await asyncio.to_thread(hxcerts.adcs_add, d, operator(r))
        try:
            msg = await adcs_test_one(aid, operator(r))
        except (Refused, hxcerts.Error) as e:
            return {'ok': True, 'id': aid, 'warning': True, 'message': 'Added, but the test failed: ' + _err(e)}
        return {'ok': True, 'id': aid, 'message': 'Added. ' + msg}

    async def adcs_test(r, d):
        need(set(d) <= {'id'}, 'Unknown field')
        return {'ok': True, 'message': await adcs_test_one(num(d), operator(r))}

    async def adcs_delete(r, d):
        await asyncio.to_thread(hxcerts.adcs_delete, num(d), operator(r))
        return {'ok': True}

    async def ca_create(r, d):
        return {'ok': True, 'ca': await asyncio.to_thread(hxcerts.ca_create, d, operator(r))}

    async def ca_delete(r, d):
        await asyncio.to_thread(hxcerts.ca_delete, operator(r))
        return {'ok': True}

    async def settings(r, d):
        return {'ok': True, 'settings': await asyncio.to_thread(hxcerts.save_settings, d, operator(r))}

    async def start(app):
        app['hx_certs'] = asyncio.get_running_loop().create_task(certs.loop(app))

    async def stop(app):
        t = app.get('hx_certs')
        if t:
            t.cancel()

    app.router.add_get(p + 'overview', handler(overview))
    app.router.add_get(p + 'inventory', handler(inventory))
    app.router.add_get(p + 'cert', handler(cert))
    app.router.add_get(p + 'download', handler(download))
    for path, fn, raw in (('certs/create', create, False), ('certs/update', update, False), ('certs/issue', issue, False),
                          ('certs/continue', resume, False), ('certs/import', import_, True), ('certs/complete', complete, True),
                          ('certs/export', export, False), ('certs/revoke', revoke, False), ('certs/delete', delete, False),
                          ('certs/deploy', deploy_cert, False), ('targets/add', target_add, False), ('targets/delete', target_delete, False),
                          ('targets/deploy', target_deploy, False), ('discover', discover, False), ('trust', trust, False),
                          ('scan', scan, False), ('endpoints/add', endpoint_add, False), ('endpoints/delete', endpoint_delete, False),
                          ('inventory/delete', inventory_delete, False), ('accounts/add', account_add, True),
                          ('accounts/delete', account_delete, False), ('dns/add', dns_add, False), ('dns/test', dns_test, False),
                          ('dns/delete', dns_delete, False), ('ca/create', ca_create, False), ('ca/delete', ca_delete, False),
                          ('adcs/find', adcs_find, False), ('adcs/add', adcs_add, False), ('adcs/test', adcs_test, False),
                          ('adcs/delete', adcs_delete, False),
                          ('settings', settings, False)):
        app.router.add_post(p + path, handler(fn, raw))
    if g.get('HX_CERTS_LOOP', True):
        app.on_startup.append(start)
        app.on_cleanup.append(stop)
    return certs
