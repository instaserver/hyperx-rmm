"""HX DEVICE TOOLS 1.0.0: the device page's Tools tab. Files, services, processes, event logs, the registry and
scheduled tasks on one device, without opening a remote session.

Lives inside the Remote broker (hxremote-native), next to the Script Library, and uses the same two already-authorised
paths to the device, so nothing new is installed on devices and agents need no update:
  * Linux: root SSH with the managed, lease-based trust. device_tools_linux.py runs once with python3.
  * Windows: the signed one-time shell_open ticket (agent PowerShell policy). device_tools_windows.ps1 runs once as
    NT AUTHORITY\\SYSTEM through device_tools_runner.ps1.
The browser never sends code. It names a tool, an action and its arguments; this module checks them against a fixed
list and hands them to the device program as Base64 JSON data, which uses them only as literal paths, names and values.

Permissions (hxrbac): looking (lists) needs Remote tools ('tools'); a file download reads
any file as root or SYSTEM, so it needs Change with remote tools like; every change needs Change with
remote tools ('tools.change'), which can require four-eyes approval. Both are device permissions, so device-group and
client limits apply. Every request is a POST and goes to the audit log as remote/tools.<tool>.<action> with the device
and the path, name or process it touched (uploaded file contents are recorded as a SHA-256, never stored).

Routes (prefix /updates/remote/tools/api/):
  GET  state?host=H                       which tools this device offers now, and what the signed-in role may do
  POST files|services|processes|events|registry|tasks   {"host": H, "action": ..., arguments}
  POST files/upload?host=H&path=P&name=N&size=S&sha256=X[&overwrite=1]   raw file bytes (application/octet-stream)
"""
import asyncio, base64, hashlib, json, logging, os, pathlib, re, time
from aiohttp import web
import script_library
import win_seal  # HX SEALED HAND-OVER 1.0

MARK = 'HX DEVICE TOOLS 1.0.0'
APP = pathlib.Path(__file__).resolve().parent
DISABLED = pathlib.Path(os.environ.get('HX_DEVICE_TOOLS_DISABLED', '/etc/hyperx-rmm/remote/device-tools.disabled'))
LOG = logging.getLogger('hyperx-remote')
NAME = re.compile(r'[A-Z0-9][A-Z0-9-]{0,62}\Z')
ANSWER = '@@HXTOOL@@'
MAX_ANSWER = 16 * 1024 * 1024
UPLOAD = {'linux': 8 * 1024 * 1024, 'windows': 256 * 1024}   # typed into the agent console on Windows: keep it small
GLOBAL = 6

# tool -> action -> (permission, platforms, seconds). 'tools' only looks; 'tools.change' changes the device.
L, W, LW = ('linux',), ('windows',), ('linux', 'windows')
ACTIONS = {
    'files': {'list': ('tools', LW, 90), 'download': ('tools.change', LW, 300), 'mkdir': ('tools.change', LW, 90),
              'rename': ('tools.change', LW, 90), 'delete': ('tools.change', LW, 300)},
    'services': {'list': ('tools', LW, 120), 'start': ('tools.change', LW, 150), 'stop': ('tools.change', LW, 150),
                 'restart': ('tools.change', LW, 150), 'enable': ('tools.change', L, 120), 'disable': ('tools.change', L, 120),
                 'startup': ('tools.change', W, 120)},
    'processes': {'list': ('tools', LW, 120), 'kill': ('tools.change', LW, 90)},
    'events': {'list': ('tools', LW, 180)},
    'registry': {'list': ('tools', W, 90), 'set': ('tools.change', W, 90), 'delete_value': ('tools.change', W, 90),
                 'create_key': ('tools.change', W, 90), 'delete_key': ('tools.change', W, 120)},
    'tasks': {'list': ('tools', LW, 180), 'run': ('tools.change', LW, 120), 'stop': ('tools.change', LW, 120),
              'start': ('tools.change', L, 120), 'enable': ('tools.change', LW, 120), 'disable': ('tools.change', LW, 120),
              'delete': ('tools.change', W, 120), 'create': ('tools.change', W, 120)},
}
UPLOAD_ACTION = ('tools.change', LW, 300)
LABELS = {'files': 'Files', 'services': 'Services', 'processes': 'Processes', 'events': 'Event logs', 'registry': 'Registry', 'tasks': 'Scheduled tasks'}


def permission(tool, action):
    """The permission a request needs (hxrbac.classify uses this). Unknown tools and actions need the change permission."""
    if tool == 'files' and action == 'upload':
        return UPLOAD_ACTION[0]
    spec = ACTIONS.get(tool, {}).get(action)
    return spec[0] if spec else 'tools.change'


class Refused(Exception):
    pass


def need(ok, message):
    if not ok:
        raise Refused(message)


# ------------------------------------------------------------------------------------------------------- arguments
def _text(v, n, what, empty=True):
    need(isinstance(v, str) and len(v) <= n and (empty or v) and not any(ord(c) < 32 or 0xD800 <= ord(c) <= 0xDFFF for c in v), 'Invalid ' + what)
    return v


def _int(v, lo, hi, what):
    need(type(v) is int and lo <= v <= hi, 'Invalid ' + what)
    return v


ARGS = {
    'path': lambda v: _text(v, 4096, 'path'),
    'name': lambda v: _text(v, 255, 'name'),
    'recursive': lambda v: v is True,
    'overwrite': lambda v: v is True,
    'force': lambda v: v is True,
    'tree': lambda v: v is True,
    'pid': lambda v: _int(v, 1, 2 ** 31 - 1, 'process'),
    'startup': lambda v: _text(v, 32, 'startup type', False),
    'log': lambda v: _text(v, 256, 'log'),
    'source': lambda v: _text(v, 256, 'source'),
    'level': lambda v: _int(v, 0, 7, 'level'),
    'hours': lambda v: _int(v, 1, 2160, 'time range'),
    'count': lambda v: _int(v, 1, 2000, 'count'),
    'id': lambda v: _int(v, 0, 65535, 'event ID'),
    'text': lambda v: _text(v, 200, 'search text'),
    'kind': lambda v: _text(v, 16, 'value type', False),
    'data': lambda v: _text(v, 3000, 'value') if isinstance(v, str) else [_text(x, 3000, 'value') for x in v][:200] if isinstance(v, list) and len(v) <= 200 else _text(None, 0, 'value'),
    'command': lambda v: _text(v, 1024, 'program'),
    'arguments': lambda v: _text(v, 2048, 'arguments'),
    'description': lambda v: _text(v, 500, 'description'),
    'trigger': lambda v: _text(v, 16, 'trigger', False),
    'at': lambda v: _text(v, 40, 'start time'),
    'days': lambda v: [_text(x, 10, 'day', False) for x in v] if isinstance(v, list) and len(v) <= 7 else _text(None, 0, 'days'),
}


def arguments(tool, d):
    """{'tool', 'action', ...} for the device program, from the request body. Unknown fields are refused."""
    need(isinstance(d, dict), 'Invalid request')
    action = d.get('action')
    need(isinstance(action, str) and action in ACTIONS.get(tool, {}), 'Unknown action')
    out = {'tool': tool, 'action': action}
    for k, v in d.items():
        if k in ('host', 'action'):
            continue
        need(k in ARGS, 'Unknown field: ' + str(k)[:40])
        out[k] = ARGS[k](v)
    return out


def parse(output):
    """The device program's answer: the last line that starts with the marker."""
    text = output.decode('utf-8', 'replace') if isinstance(output, (bytes, bytearray)) else output
    i = text.rfind(ANSWER)
    need(i >= 0, 'The device did not answer (no result from the tool)')
    line = text[i + len(ANSWER):].split('\n', 1)[0].strip()
    try:
        d = json.loads(line)
    except ValueError:
        raise Refused('The device answer could not be read')
    need(isinstance(d, dict), 'The device answer could not be read')
    return d


def linux_program(args):
    src = (APP / 'device_tools_linux.py').read_text()
    payload = base64.b64encode(json.dumps(args).encode()).decode()
    # A quoted heredoc: the shell expands nothing in it, and Base64 has no quote or newline to break out with.
    return ("exec /usr/bin/env python3 -I - <<'HXTOOLEOF'\n" + "HX_ARGS = '" + payload + "'\n" + src.rstrip('\n') + "\nHXTOOLEOF\n")


def windows_program(args):
    """(script, sealed environment or None). HX SEALED HAND-OVER 1.0: the arguments travel sealed (win_seal.py), so a
    registry value or a password never becomes script text that Script Block Logging would keep."""
    return win_seal.tool_program((APP / 'device_tools_windows.ps1').read_text(), args)


# ------------------------------------------------------------------------------------------------------------ tools
class Tools:
    def __init__(self, broker, g, lib):
        self.broker = broker; self.g = g; self.lib = lib
        self.locks = {}; self.slots = None

    def kind(self, host):
        """('linux'|'windows', None) when the device can run a tool now; (kind or None, reason) otherwise."""
        now = time.time()
        data, rows = self.lib.fleet(now)
        row = next((x for x in rows if x['name'] == host), None)
        if not data or not row:
            return None, 'Device not found in the device list'
        shell, why = self.lib.status(host, row['kind'], data, now)
        return row['kind'], (None if shell else why)

    def state(self, host, session):
        import hxrbac
        need(isinstance(host, str) and NAME.fullmatch(host), 'Invalid device')
        kind, why = self.kind(host)
        tools = [t for t in ACTIONS if kind and any(kind in spec[1] for spec in ACTIONS[t].values())]
        perms = {p: hxrbac.can(session, p, [host]) for p in ('tools', 'tools.change')}
        return {'host': host, 'kind': kind, 'available': bool(kind) and not why and not DISABLED.exists(),
                'reason': 'Remote tools are turned off on this server' if DISABLED.exists() else why,
                'tools': [{'key': t, 'label': LABELS[t]} for t in tools],
                'actions': {t: sorted(a for a, spec in ACTIONS[t].items() if kind in spec[1]) for t in tools},
                'can_view': perms['tools'], 'can_change': perms['tools.change'],
                'change_needs_approval': perms['tools.change'] and hxrbac.needs_approval(session, 'tools.change'),
                'upload_limit': UPLOAD.get(kind)}

    # Hooks for other fixed device programs on the same two paths (endpoint_security.py, HX ENDPOINT SECURITY 1.0.0).
    OFF = 'Remote tools are turned off on this server'

    def disabled(self):
        return DISABLED.exists()

    def spec(self, args):
        return UPLOAD_ACTION if args['action'] == 'upload' else ACTIONS[args['tool']][args['action']]

    def label(self, args):
        return LABELS[args['tool']]

    def program(self, kind, args):
        return linux_program(args) if kind == 'linux' else windows_program(args)

    async def run(self, host, args, timeout, operator=''):
        need(not self.disabled(), self.OFF)
        need(isinstance(host, str) and NAME.fullmatch(host), 'Invalid device')
        kind, why = self.kind(host)
        need(kind and not why, why or 'Device not available')
        spec = self.spec(args)
        need(kind in spec[1], self.label(args) + ': this action is not available on ' + kind.capitalize())
        shell = self.lib.route(host)   # the authoritative check, right before running, as the terminal does it
        need(shell == ('bash' if kind == 'linux' else 'powershell'), 'Device is no longer reachable (offline, trust expired or policy changed)')
        if self.slots is None:
            self.slots = asyncio.Semaphore(GLOBAL)
        lock = self.locks.setdefault(host, asyncio.Lock())
        started = time.monotonic()
        async with self.slots, lock:
            if kind == 'linux' and self.lib.linux_path(host) == 'agent':   # HX LINUX AGENT CHANNEL 1.0
                out = await self.run_linux_agent(host, self.program(kind, args), timeout, operator)
            elif kind == 'linux':
                out = await self.run_linux(host, self.program(kind, args), timeout)
            else:
                try:
                    body, sealed = self.program(kind, args)
                except win_seal.SealError as e:
                    raise Refused(str(e))
                out = await self.run_windows(host, body, timeout, operator, sealed)
        LOG.info('Device tool host=%s tool=%s action=%s seconds=%.1f', host, args['tool'], args['action'], time.monotonic() - started)
        answer = parse(out)
        if 'error' in answer:
            raise Refused(str(answer['error'])[:500])
        return answer

    async def run_linux(self, host, body, timeout):
        data = body.encode()
        proc = await asyncio.create_subprocess_exec(*self.lib.linux_args(host, len(data), timeout), stdin=asyncio.subprocess.PIPE,
                                                    stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
                                                    env={'PATH': '/usr/bin:/bin', 'HOME': str(self.g['HOME']), 'LANG': 'C.UTF-8'})
        out = bytearray()
        try:
            proc.stdin.write(data)
            await proc.stdin.drain()

            async def pump():
                while True:
                    chunk = await proc.stdout.read(65536)
                    if not chunk:
                        return
                    out.extend(chunk)
                    need(len(out) <= MAX_ANSWER, 'The answer from the device was larger than 16 MB')
            await asyncio.wait_for(pump(), timeout + 30)
            await asyncio.wait_for(proc.wait(), 15)
        except asyncio.TimeoutError:
            raise Refused('No answer from the device within %d seconds' % timeout)
        except (BrokenPipeError, ConnectionResetError):
            pass
        finally:
            # Closing stdin makes the device stop the program and everything it started (see linux_args).
            try:
                proc.stdin.close()
            except Exception:
                pass
            if proc.returncode is None:
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                await proc.wait()
        if proc.returncode == 255 and ANSWER.encode() not in out:
            raise Refused('SSH connection failed (device unreachable or trust expired)')
        return bytes(out)

    async def run_linux_agent(self, host, body, timeout, operator):
        """The same program through the agent's script stream, for a device without SSH trust (HX LINUX AGENT CHANNEL
        1.0). The program reaches bash through a pipe on the device, never a file."""
        g = self.g
        try:
            sock = await asyncio.to_thread(g['request_mac_script'], host, (operator or 'unknown')[:40] + ' (tools)')
        except g['AgentShellError'] as e:
            raise Refused('Agent refused the session: ' + str(e)[:200])
        sock.setblocking(False)
        reader, writer = await asyncio.open_connection(sock=sock, limit=1 << 20)
        session = AgentToolSession(reader, writer, g['frame'])
        try:
            result = await asyncio.wait_for(session.run(body.encode(), max(30, int(timeout))), timeout + 120)
        except asyncio.TimeoutError:
            await session.stop()
            raise Refused('No answer from the device within %d seconds' % timeout)
        except script_library.MacError as e:
            raise Refused(str(e))
        finally:
            await session.close()
        if result['state'] == 'timeout':
            raise Refused('The device did not finish within %d seconds' % timeout)
        if result['state'] in ('error', 'cancelled'):
            raise Refused(result.get('message') or 'The tool could not run on the device')
        return result['output']

    async def run_windows(self, host, body, timeout, operator, sealed=None):
        g = self.g
        try:
            sock = await asyncio.to_thread(g['request_agent_shell'], host, (operator or 'unknown')[:40] + ' (tools)')
        except g['AgentShellError'] as e:
            raise Refused('Agent refused the session: ' + str(e)[:200])
        sock.setblocking(False)
        reader, writer = await asyncio.open_connection(sock=sock, limit=1 << 20)
        session = ToolSession(reader, writer, g['frame'])
        try:
            result = await asyncio.wait_for(session.run(body, timeout, sealed), timeout + 240)
        except asyncio.TimeoutError:
            raise Refused('No answer from the device within the time limit')
        except script_library.WinError as e:
            raise Refused(str(e))
        finally:
            await session.close()
        if result['state'] == 'timeout':
            raise Refused('The device did not finish within %d seconds' % timeout)
        if result['state'] == 'error':
            raise Refused(result.get('message') or 'The tool could not run on the device')
        return result['output']


class AgentToolSession(script_library.MacSession):
    """The agent script stream with the whole answer kept (a tool parses it), up to MAX_ANSWER."""
    TRIM = False
    LIMIT = MAX_ANSWER


class ToolSession(script_library.WinSession):
    """The Script Library's agent PowerShell driver with the tools runner: whole answers, read back in larger batches."""
    RUNNER = 'device_tools_runner.ps1'
    BATCH = 120   # a batch must fit on the 160-row console, or ConPTY may skip lines while it scrolls


# ------------------------------------------------------------------------------------------------------------- HTTP
async def json_body(r, limit=16384):
    if r.content_length is not None and r.content_length > limit:
        raise web.HTTPRequestEntityTooLarge(max_size=limit, actual_size=r.content_length)
    try:
        d = await r.json()
    except ValueError:
        raise Refused('Invalid JSON')
    r['hx_body'] = d
    return d


def routes(app, prefix, broker, g, lib):
    tools = Tools(broker, g, lib)
    p = prefix + 'tools/api/'
    headers = {'Cache-Control': 'no-store'}

    def operator(r):
        return broker.session(r)[1][1]

    def fail(e, status=400):
        return web.json_response({'error': str(e)}, status=status, headers=headers)

    async def state(r):
        try:
            return web.json_response(tools.state(r.query.get('host'), g['ops_identity'](r.headers)), headers=headers)
        except Refused as e:
            return fail(e)

    def handler(tool):
        async def h(r):
            try:
                d = await json_body(r)
                host = d.get('host') if isinstance(d, dict) else None
                args = arguments(tool, d)
                answer = await tools.run(host, args, ACTIONS[tool][args['action']][2], operator(r))
                return web.json_response(answer, headers=headers)
            except Refused as e:
                return fail(e)
        return h

    async def upload(r):
        q = r.query
        r['hx_body'] = {k: q.get(k) for k in ('host', 'path', 'name', 'size', 'sha256', 'overwrite') if k in q}
        try:
            need(r.content_type == 'application/octet-stream', 'Send the file as application/octet-stream')
            host = q.get('host')
            kind, why = tools.kind(host) if isinstance(host, str) and NAME.fullmatch(host) else (None, 'Invalid device')
            need(kind and not why, why or 'Device not available')
            limit = UPLOAD[kind]
            need((q.get('size') or '').isdigit() and 0 <= int(q['size']) <= limit,
                 'Files up to %d KB can be uploaded to this device here; use a remote session for larger files' % (limit // 1024))
            size = int(q['size'])
            need(re.fullmatch(r'[0-9a-f]{64}', q.get('sha256') or ''), 'Invalid checksum')
            data = bytearray()
            while True:
                chunk = await r.content.read(65536)
                if not chunk:
                    break
                data.extend(chunk)
                need(len(data) <= size, 'The file is larger than announced')
            need(len(data) == size and hashlib.sha256(data).hexdigest() == q['sha256'], 'The upload arrived incomplete; try again')
            args = {'tool': 'files', 'action': 'upload', 'path': ARGS['path'](q.get('path')), 'name': ARGS['name'](q.get('name')),
                    'overwrite': q.get('overwrite') == '1', 'data': base64.b64encode(bytes(data)).decode()}
            return web.json_response(await tools.run(host, args, UPLOAD_ACTION[2], operator(r)), headers=headers)
        except Refused as e:
            return fail(e)

    app.router.add_get(p + 'state', state)
    app.router.add_post(p + 'files/upload', upload)
    for tool in ACTIONS:
        app.router.add_post(p + tool, handler(tool))
    return tools
