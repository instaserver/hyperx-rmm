#!/usr/bin/env python3
"""Private HTTP origin for the existing Ops TLS proxy. Never publish directly."""
import http.server, ipaddress, json, pathlib, threading
ROOT=pathlib.Path('/var/lib/hyperx-rmm/agent-release'); SECRET=pathlib.Path('/etc/hyperx-rmm/agent-release'); LIMIT=8*1024*1024
ROUTES={'/deploy/linux':('Install-HyperXAgent.sh',True),'/deploy/debian':('Install-HyperXAgent.sh',True),'/deploy/debain':('Install-HyperXAgent.sh',True),'/deploy/ubuntu':('Install-HyperXAgent.sh',True),'/deploy/windows':('Install-HyperXAgent.ps1',True),'/deploy/macos':('Install-HyperXAgent-macOS.sh',True),'/deploy/windows.msi':('HyperX-Agent.msi',True),'/agents/stable/macos.json':('macos.json',False),'/agents/stable/linux.json':('linux.json',False),'/agents/stable/windows.json':('windows.json',False),'/agents/stable/release.json':('release.json',False)}
EDGE_HEADERS=('CF-Connecting-IP','CF-Connecting-IPv6','CF-Ray','CF-Visitor','CF-Worker','True-Client-IP','CF-IPCountry','CF-Access-Jwt-Assertion')
def permitted(peer,headers,proxy,networks,excluded):
    # Only the actual proxy TCP peer may attest client addresses. NPM must overwrite both headers.
    try:
        if ipaddress.ip_address(peer)!=proxy:return False
        if any(headers.get_all(h) for h in EDGE_HEADERS):return False
        values=[]
        for name in ('X-HX-Client','X-HX-Transport'):
            a=headers.get_all(name) or []
            if len(a)!=1:return False
            values.append(ipaddress.ip_address(a[0]))
        # Deny real-IP rewritten requests and any explicitly excluded ingress source.
        return values[0]==values[1] and all(v not in excluded and any(v in n for n in networks) for v in values)
    except (ValueError,TypeError):return False
class Handler(http.server.BaseHTTPRequestHandler):
    server_version='HyperX-Agent-Release/1.1';sys_version=''
    def setup(self):self.request.settimeout(8);super().setup()
    def log_message(self,fmt,*args):pass
    def do_GET(self):self.serve(False)
    def do_HEAD(self):self.serve(True)
    def send_error(self,code,message=None,explain=None):
        # No cacheable errors or echoed user input.
        self.send_response(code);self.send_header('Cache-Control','no-store, private');self.send_header('Content-Length','0');self.end_headers()
    def serve(self,head):
        if not permitted(self.client_address[0],self.headers,self.server.proxy,self.server.networks,self.server.excluded):self.send_error(403);return
        item=ROUTES.get(self.path)
        if not item:self.send_error(404);return
        filename,private=item
        if private and not (SECRET/'deployment.enabled').is_file():self.send_error(403);return
        try:
            with (ROOT/'current'/filename).open('rb') as f:data=f.read(LIMIT+1)
            if len(data)>LIMIT:raise ValueError('too large')
        except (OSError,ValueError):self.send_error(503);return
        msi=filename.endswith('.msi')
        self.send_response(200);self.send_header('Content-Type','application/x-msi' if msi else 'text/plain; charset=utf-8' if private else 'application/json')
        if msi:self.send_header('Content-Disposition','attachment; filename="HyperX-Agent.msi"');self.send_header('Content-Length',str(len(data)));self.send_header('Cache-Control','no-store, private, max-age=0');self.send_header('X-Content-Type-Options','nosniff');self.end_headers()
        if not head:self.wfile.write(data)
class Server(http.server.ThreadingHTTPServer):
    daemon_threads=True;allow_reuse_address=True;request_queue_size=32
    def __init__(self,*a,**kw):self.slots=threading.BoundedSemaphore(16);super().__init__(*a,**kw)
    def process_request(self,request,address):
        if not self.slots.acquire(blocking=False):self.shutdown_request(request);return
        try:super().process_request(request,address)
        except BaseException:self.slots.release();raise
    def process_request_thread(self,*a):
        try:super().process_request_thread(*a)
        finally:self.slots.release()
def main():
    c=json.loads((SECRET/'server.json').read_text());networks=[ipaddress.ip_network(x,strict=True) for x in c['allowed_networks']]
    if not networks or any(n.version!=4 or not n.subnet_of(ipaddress.ip_network('10.0.0.0/8')) and not n.subnet_of(ipaddress.ip_network('172.16.0.0/12')) and not n.subnet_of(ipaddress.ip_network('192.168.0.0/16')) for n in networks):raise ValueError('Explicit private IPv4 LAN allowlist required')
    s=Server((c['bind'],8445),Handler);s.proxy=ipaddress.ip_address(c['proxy']);s.networks=networks;s.excluded={ipaddress.ip_address(x) for x in c['excluded_clients']};s.serve_forever()
if __name__=='__main__':main()
