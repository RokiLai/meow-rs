#!/bin/sh
# Run with a Linux ARM64 binary in a disposable network namespace. No live nodes.
set -eu
python3 - "${1:-target/slim/meow}" <<'PY'
import base64, hashlib, http.client, http.server, ipaddress, json, os
import pathlib, socket, statistics, struct, subprocess, sys, tempfile, threading, time

binary = pathlib.Path(sys.argv[1]).resolve()
loop = '127.0.0.1'
groups = ['Zebra', 'Alpha', 'Middle']
nodes = []
for i in range(150):
    n = dict(name=f'node-{i}', server=loop, port=20000+i, udp=True)
    if i < 146:
        n.update(type='vless', network='tcp', tls=True, flow='xtls-rprx-vision',
                 uuid='00000000-0000-4000-8000-000000000001', servername='test.invalid')
        n['client-fingerprint'] = 'chrome'
        n['reality-opts'] = {'public-key': 'AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE', 'short-id': 'abcd'}
    elif i < 149:
        n.update(type='hysteria2', password='fixture', sni='test.invalid', alpn=['h3'])
    else:
        n.update(type='ss', cipher='chacha20-ietf-poly1305', password='fixture')
        n['dialer-proxy'] = 'node-0'
    nodes.append(n)

config = {
    'mode': 'rule', 'log-level': 'warning', 'bind-address': loop,
    'port': 17890, 'socks-port': 17891, 'redir-port': 17892, 'mixed-port': 17893,
    'listeners': [{'name':'tp', 'type':'tproxy', 'port':17895, 'listen':loop,
                   'transparent':True, 'firewall':False, 'udp':True}],
    'external-controller': loop+':19090', 'external-ui': 'ui',
    'dns': {'enable':True, 'listen':loop+':17874', 'enhanced-mode':'fake-ip',
            'nameserver':[loop+':19999'], 'fake-ip-filter-mode':'rule',
            'fake-ip-filter':['DOMAIN,qyapi.weixin.qq.com,fake-ip',
                              'DOMAIN-SUFFIX,gvt2.com,fake-ip',
                              'DOMAIN-SUFFIX,qq.com,real-ip',
                              'DOMAIN-WILDCARD,+.lan,real-ip',
                              'MATCH,fake-ip'],
            'fake-ip-range':'198.18.0.1/16'},
    'proxies':nodes,
    'proxy-groups':[dict(name=g, type='select', proxies=['DIRECT','REJECT']) for g in groups],
    'rules':['AND,((IP-CIDR,127.0.0.0/8,no-resolve),(DST-PORT,17890)),REJECT',
             'DOMAIN-SUFFIX,gvt2.com,Zebra','MATCH,DIRECT']
}

def api(path):
    c = http.client.HTTPConnection(loop, 19090, timeout=5)
    c.request('GET', path)
    r = c.getresponse()
    data = r.read()
    c.close()
    assert r.status == 200, (path, r.status)
    return json.loads(data)

def rss():
    return int(next(x for x in pathlib.Path(f'/proc/{proc.pid}/status').read_text().splitlines()
                    if x.startswith('VmRSS:')).split()[1])

payload = bytes(range(256)) * 32768
class Origin(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)
    def log_message(self, *args):
        pass

def transfer(port):
    start = time.monotonic()
    c = http.client.HTTPConnection(loop, port, timeout=10)
    c.request('GET', f'http://{loop}:{origin.server_port}/fixture')
    r = c.getresponse()
    data = r.read()
    elapsed = time.monotonic() - start
    c.close()
    assert r.status == 200 and data == payload
    return len(data)/(1024**2)/elapsed

with tempfile.TemporaryDirectory() as folder, http.server.HTTPServer((loop,0), Origin) as origin:
    root = pathlib.Path(folder)
    (root/'ui').mkdir()
    (root/'ui/index.html').write_text('router-fixture')
    (root/'config.yaml').write_text(json.dumps(config))
    cmd = [str(binary), '-d', folder, '-f', str(root/'config.yaml'), '--no-external-plugins']
    subprocess.run(cmd+['-t'], check=True, timeout=20)
    threading.Thread(target=origin.serve_forever,daemon=True).start()
    proc = subprocess.Popen(cmd, cwd=folder)
    try:
        deadline = time.monotonic()+15
        while proc.poll() is None and time.monotonic()<deadline:
            try:
                version = api('/version')['version']
                break
            except ConnectionRefusedError:
                time.sleep(.05)
        else:
            raise RuntimeError('API failed to start')
        time.sleep(1)
        idle = rss()
        proxies = api('/proxies')['proxies']
        assert all(n['name'] in proxies for n in nodes)
        assert proxies['node-0'].get('udp') is True, proxies['node-0']
        assert proxies['node-146'].get('udp') is True, proxies['node-146']
        assert proxies['node-149'].get('udp') is True, proxies['node-149']
        assert [x for x in proxies['GLOBAL']['all'] if x in groups] == groups
        assert len(api('/rules')['rules']) == 3
        assert 'connections' in api('/connections')
        assert 'enabled' in api('/logbook') and 'enabled' in api('/traffic/ledger')
        assert api('/direct-learner')['enabled'] is False
        with socket.create_connection((loop,19090),5) as ws:
            key = base64.b64encode(os.urandom(16)).decode()
            ws.sendall((f'GET /connections?interval=1000 HTTP/1.1\r\nHost: {loop}:19090\r\n'
                        'Connection: Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Version: 13\r\n'
                        f'Sec-WebSocket-Key: {key}\r\n\r\n').encode())
            expected = base64.b64encode(hashlib.sha1((key+'258EAFA5-E914-47DA-95CA-C5AB0DC85B11').encode()).digest())
            headers = ws.makefile('rb')
            assert b' 101 ' in headers.readline()
            assert expected in http.client.parse_headers(headers)['Sec-WebSocket-Accept'].encode()
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as dns:
            dns.settimeout(5)
            for labels in (b'\x07beacons\x04gvt2\x03com\0', b'\x05qyapi\x06weixin\x02qq\x03com\0'):
                dns.sendto(struct.pack('!6H',42,256,1,0,0,0)+labels+b'\0\1\0\1',(loop,17874))
                answer = dns.recv(2048)
                assert ipaddress.ip_address(answer[-4:]) in ipaddress.ip_network('198.18.0.0/16')
        for port in (17890, 17893):
            for req in (f'CONNECT 127.0.0.1:{port} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n',
                        f'GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n'):
                with socket.create_connection((loop, port), 5) as s:
                    s.sendall(req.encode())
                    resp = s.recv(256)
                    assert resp.startswith(b'HTTP/1.1 508 Loop Detected\r\n'), (port, req, resp)
        for port in (17891,17893):
            with socket.create_connection((loop,port),5) as s:
                s.sendall(b'\x05\x01\x00')
                assert s.recv(2,socket.MSG_WAITALL)==b'\x05\x00'
        for port in (17892,17895):
            assert f':{port:04X} ' in pathlib.Path('/proc/net/tcp').read_text()+pathlib.Path('/proc/net/tcp6').read_text()
        transfer(17893)
        speeds = [transfer(17890) for _ in range(7)]
        print(json.dumps(dict(binary=binary.name,version=version,nodes=len(nodes),idle_RSS_KiB=idle,
                              after_RSS_KiB=rss(),localhost_MiB_s=round(statistics.median(speeds),1))))
    finally:
        proc.terminate()
        proc.wait(timeout=10)
        origin.shutdown()
PY
