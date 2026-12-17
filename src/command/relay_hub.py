#!/usr/bin/env python3
"""HX RELAY 1.0: the server end of agent relays (hxrelay.service, 127.0.0.1:8451, published as /agents/relay/link).

A relay is a Linux agent at a remote site that an administrator turned on (High availability page, a signed relay_on
job). It opens one outbound TLS connection to the HyperX RMM URL, through Nginx Proxy Manager, and upgrades it to the
hx-relay-1 protocol. Agents at the site connect to the relay's port as if it were this server's SSH port; the relay
carries each connection as a stream over that one link, and this hub connects the stream to the local SSH server.

The relay never sees inside the streams: agents still log in with their own keys and check this server's pinned host
key end to end. A relay proves who it is by signing a fresh nonce with its own agent key (ssh-keygen -Y, namespace
hyperx-relay), checked against the key it enrolled with. Only relays that are turned on may link.

The hub reaches SSH on its own loopback address, SSH_HOST (127.0.0.2), never 127.0.0.1. The installer adds an sshd
drop-in (SSHD_DROPIN) that lets connections to that address log in only as hxsentinel, with a key: a relay carries
agents, not people, so nobody at a relay's site can try a password or another account on this server through it. The hub
refuses links while that drop-in is missing (HX SECURITY REVIEW, 1.4.0).

Frames, both ways: type (1 byte), stream id (4 bytes), payload length (2 bytes), payload (at most 32768 bytes).
"""
import asyncio, ipaddress, json, os, pathlib, re, secrets, struct, subprocess, sys, tempfile, time

import hxha
import hxsettings as HXS

PORT = 8451
PATH = '/agents/relay/link'
PROTOCOL = 'hx-relay-1'
NAMESPACE = 'hyperx-relay'
HELLO, AUTH, READY, OPEN, DATA, CLOSE, PING, PONG = range(1, 9)
HEAD = struct.Struct('>BIH')
MAX_PAYLOAD = 32768
MAX_STREAMS = 256
SSH_HOST = '127.0.0.2'
SSHD_DROPIN = pathlib.Path('/etc/ssh/sshd_config.d/hyperx-rmm-relay.conf')
IDLE = 75
LINKS = {}                     # host -> Link


def frame(kind, sid=0, payload=b''):
    if isinstance(payload, (dict, list)):
        payload = json.dumps(payload, separators=(',', ':')).encode()
    if len(payload) > MAX_PAYLOAD:
        raise ValueError('Frame too large')
    return HEAD.pack(kind, sid, len(payload)) + payload


async def read_frame(reader, timeout):
    head = await asyncio.wait_for(reader.readexactly(HEAD.size), timeout)
    kind, sid, n = HEAD.unpack(head)
    if not HELLO <= kind <= PONG or n > MAX_PAYLOAD:
        raise ValueError('Invalid frame')
    payload = await asyncio.wait_for(reader.readexactly(n), timeout) if n else b''
    return kind, sid, payload


def message(host, nonce):
    return ('hyperx-relay-1\n%s\n%s\n' % (host, nonce)).encode()


def agent_key(host):
    sys.path.insert(0, '/opt/hyperx-rmm/ops/sentinel') if '/opt/hyperx-rmm/ops/sentinel' not in sys.path else None
    import protocol
    a = protocol.registry()[1].get(host)
    return a['key'] if a and a['kind'] == 'linux' else None


def verify(host, key, nonce, signature, keygen='ssh-keygen'):
    """True when signature is the relay host's own agent key signing this link's nonce."""
    if not isinstance(signature, str) or len(signature) > 4096 or not signature.startswith('-----BEGIN SSH SIGNATURE-----'):
        return False
    if not re.fullmatch(r'[A-Za-z0-9+/=]+', key or ''):
        return False
    with tempfile.TemporaryDirectory() as d:
        allowed = pathlib.Path(d) / 'allowed'; sig = pathlib.Path(d) / 'sig'
        allowed.write_text('%s namespaces="%s" ssh-ed25519 %s\n' % (host, NAMESPACE, key))
        sig.write_text(signature)
        try:
            r = subprocess.run([keygen, '-Y', 'verify', '-f', str(allowed), '-I', host, '-n', NAMESPACE, '-s', str(sig)],
                               input=message(host, nonce), capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            return False
        return r.returncode == 0


def sshd_fenced(path=None):
    """True when sshd limits connections to SSH_HOST to hxsentinel key logins (the installer's drop-in)."""
    try:
        text = pathlib.Path(path or SSHD_DROPIN).read_text()
    except OSError:
        return False
    lines = [l.split('#', 1)[0].split() for l in text.splitlines()]
    lines = [l for l in lines if l]
    return (['Match', 'LocalAddress', SSH_HOST] in lines and ['AllowUsers', 'hxsentinel'] in lines
            and ['AuthenticationMethods', 'publickey'] in lines)


def allowed_relay(host):
    """The relay record when HOST may link now (turned on, or being turned on)."""
    r = hxha.relay(host)
    return r if r and r['state'] in ('enabling', 'on') else None


class Link:
    def __init__(self, host, reader, writer, ssh_port, connect=asyncio.open_connection, ssh_host=SSH_HOST):
        self.host, self.reader, self.writer, self.ssh_port, self.connect = host, reader, writer, ssh_port, connect
        self.ssh_host = ssh_host
        self.streams = {}
        self.closed = False

    async def send(self, kind, sid=0, payload=b''):
        if self.closed:
            return
        self.writer.write(frame(kind, sid, payload))
        await self.writer.drain()

    async def pump(self, sid, reader):
        """Bytes from the local SSH server to the relay."""
        try:
            while True:
                b = await reader.read(MAX_PAYLOAD)
                if not b:
                    break
                await self.send(DATA, sid, b)
        except (OSError, asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            if self.streams.pop(sid, None) is not None:
                try:
                    await self.send(CLOSE, sid)
                except (OSError, ConnectionError):
                    pass

    async def open(self, sid, payload):
        try:
            client = str(ipaddress.ip_address(json.loads(payload).get('client', '')))
        except (ValueError, AttributeError):
            client = '?'
        if sid == 0 or sid in self.streams or len(self.streams) >= MAX_STREAMS:
            await self.send(CLOSE, sid); return
        try:
            r, w = await asyncio.wait_for(self.connect(self.ssh_host, self.ssh_port), 10)
        except (OSError, asyncio.TimeoutError):
            await self.send(CLOSE, sid); return
        self.streams[sid] = w
        asyncio.get_running_loop().create_task(self.pump(sid, r))
        hxha.link_event(self.host, streams=len(self.streams), opened_from=client)

    async def run(self):
        last_note = 0
        while True:
            kind, sid, payload = await read_frame(self.reader, IDLE)
            now = time.time()
            if now - last_note > 30:
                hxha.link_event(self.host, seen=now, streams=len(self.streams)); last_note = now
            if kind == PING:
                await self.send(PONG, 0, payload[:64])
            elif kind == OPEN:
                await self.open(sid, payload)
            elif kind == DATA:
                w = self.streams.get(sid)
                if w is None:
                    continue
                w.write(payload)
                try:
                    await asyncio.wait_for(w.drain(), 30)
                except (OSError, asyncio.TimeoutError, ConnectionError):
                    self.drop(sid); await self.send(CLOSE, sid)
            elif kind == CLOSE:
                self.drop(sid)
            elif kind == PONG:
                pass
            else:
                raise ValueError('Unexpected frame')

    def drop(self, sid):
        w = self.streams.pop(sid, None)
        if w is not None:
            w.close()

    def close(self):
        self.closed = True
        for sid in list(self.streams):
            self.drop(sid)
        self.writer.close()


async def read_head(reader):
    raw = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), 10)
    if len(raw) > 8192:
        raise ValueError('Request too large')
    lines = raw.decode('latin-1').split('\r\n')
    method, path, _ = lines[0].split(' ', 2)
    headers = {}
    for l in lines[1:]:
        if ':' in l:
            k, v = l.split(':', 1); headers[k.strip().lower()] = v.strip()
    return method, path, headers


async def handle(reader, writer, key_of=agent_key, verifier=verify, relay_of=allowed_relay, ssh_port=None, ssh_host=SSH_HOST,
                 fenced=sshd_fenced):
    peer = (writer.get_extra_info('peername') or ('?',))[0]
    host = None; link = None
    try:
        if peer != HXS.PROXY:
            raise ValueError('Not from the proxy')
        method, path, h = await read_head(reader)
        host = h.get('x-hx-relay', '')
        if method != 'GET' or path != PATH or h.get('upgrade', '').lower() != PROTOCOL or not hxha.HOST.fullmatch(host):
            writer.write(b'HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'); await writer.drain(); return
        rec = relay_of(host); key = key_of(host) if rec else None
        if rec and key and not fenced():
            print('Relay %s refused: the sshd drop-in %s is missing; run the HyperX RMM installer again' % (host, SSHD_DROPIN), flush=True)
            rec = None
        if not rec or not key:
            writer.write(b'HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'); await writer.drain(); return
        writer.write(('HTTP/1.1 101 Switching Protocols\r\nUpgrade: %s\r\nConnection: Upgrade\r\n\r\n' % PROTOCOL).encode())
        nonce = secrets.token_hex(16)
        writer.write(frame(HELLO, 0, {'nonce': nonce, 'time': int(time.time())})); await writer.drain()
        kind, _, payload = await read_frame(reader, 20)
        sig = json.loads(payload).get('signature') if kind == AUTH else None
        ok = await asyncio.get_running_loop().run_in_executor(None, verifier, host, key, nonce, sig)
        if not ok:
            print('Relay %s: signature refused' % host, flush=True); return
        old = LINKS.pop(host, None)
        if old:
            old.close()
        port = ssh_port or hxha.load()['primary_port']
        link = LINKS[host] = Link(host, reader, writer, port, ssh_host=ssh_host)
        await link.send(READY, 0, {'max_streams': MAX_STREAMS, 'ping': 20})
        hxha.link_event(host, up=time.time(), seen=time.time(), peer=h.get('x-hx-client', '')[:64], streams=0)
        print('Relay %s linked' % host, flush=True)
        await link.run()
    except (ValueError, OSError, asyncio.IncompleteReadError, asyncio.TimeoutError, asyncio.LimitOverrunError, ConnectionError) as e:
        if host:
            print('Relay %s: link closed (%s)' % (host, type(e).__name__), flush=True)
    finally:
        if link is not None:
            link.close()
            if LINKS.get(host) is link:
                LINKS.pop(host, None)
                try:
                    hxha.link_down(host)
                except Exception:
                    pass
        else:
            writer.close()


async def watch():
    """Drop links whose relay was turned off."""
    while True:
        await asyncio.sleep(15)
        for host, link in list(LINKS.items()):
            try:
                ok = allowed_relay(host)
            except Exception:
                ok = True
            if not ok:
                link.close(); LINKS.pop(host, None); hxha.link_down(host)


async def main():
    os.umask(0o077)
    srv = await asyncio.start_server(handle, HXS.BIND, PORT, limit=65536)
    asyncio.get_running_loop().create_task(watch())
    async with srv:
        await srv.serve_forever()


if __name__ == '__main__':
    asyncio.run(main())
