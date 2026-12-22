# Temporary: Windows start / forward / TUN connect-disconnect check for a sing-box pin bump.
import json, os, re, socket, subprocess, sys, tempfile, time
CORES = {'1.14.7': sys.argv[1], '1.14.10': sys.argv[2]}
W = tempfile.mkdtemp(); os.chdir(W)
def ps(c): return subprocess.run(['powershell', '-NoProfile', '-Command', c], capture_output=True, text=True, timeout=40).stdout
def net():
    r = ps("Get-NetRoute | %{ $_.DestinationPrefix+' '+$_.NextHop+' '+$_.InterfaceAlias }; Get-NetAdapter -IncludeHidden | ?{$_.Name -like 'pr75*'} | %{ $_.Name }; Get-DnsClientServerAddress | %{ $_.InterfaceAlias+' '+($_.ServerAddresses -join ',') }")
    return sorted(x for x in r.splitlines() if x.strip())
def gen(core, *a): return subprocess.run([core, 'generate', *a], capture_output=True, text=True).stdout
pem = gen(CORES['1.14.10'], 'tls-keypair', 'test.local')
key = re.search(r'-----BEGIN PRIVATE KEY.*?END PRIVATE KEY-----', pem, re.S)[0]
crt = re.search(r'-----BEGIN CERTIFICATE.*?END CERTIFICATE-----', pem, re.S)[0]
TLS = {'enabled': True, 'server_name': 'test.local', 'certificate': crt.splitlines(), 'key': key.splitlines()}
U = '11111111-2222-3333-4444-555555555555'; G = {'type': 'grpc', 'service_name': 'g'}
C = {'enabled': True, 'server_name': 'test.local', 'insecure': True}
P = {'hysteria2': (dict(type='hysteria2', users=[dict(password='p')], tls=TLS), dict(type='hysteria2', password='p', tls=C)),
     'vless-grpc': (dict(type='vless', users=[dict(uuid=U)], tls=TLS, transport=G), dict(type='vless', uuid=U, packet_encoding='xudp', tls=dict(C, utls={'enabled': True, 'fingerprint': 'chrome'}), transport=G))}
def up(p, t=20):
    e = time.time() + t
    while time.time() < e:
        try: socket.create_connection(('127.0.0.1', p), .3).close(); return
        except OSError: time.sleep(.05)
    raise RuntimeError(f'port {p} not ready')
def curl(*a):
    return subprocess.run(['curl.exe', '-s', '-m', '10', '-o', 'NUL', '-w', '%{http_code}', *a], capture_output=True, text=True).stdout
def dns():
    q = b'\x12\x34\1\0\0\1\0\0\0\0\0\0\7example\3com\0\0\1\0\1'; ok = 0
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(3)
    for _ in range(10):
        try: s.sendto(q, ('1.1.1.1', 53)); ok += s.recv(2000)[:2] == b'\x12\x34'
        except OSError: pass
    return ok
def start(core, cfg, name):
    json.dump(cfg, open(name + '.json', 'w'))
    c = subprocess.run([core, 'check', '-c', name + '.json'], capture_output=True, text=True)
    if c.returncode: raise RuntimeError(c.stderr)
    return subprocess.Popen([core, 'run', '--disable-color', '-c', name + '.json'], stdout=subprocess.DEVNULL, stderr=open(name + '.log', 'w'), creationflags=0x08000000)
bad = 0; base = net()
for proto, (s, c) in P.items():
  S = start(CORES['1.14.7'], {'log': {'level': 'info'}, 'inbounds': [dict(s, listen='127.0.0.1', listen_port=21000)], 'outbounds': [{'type': 'direct'}], 'route': {'auto_detect_interface': True}}, 'srv')
  time.sleep(1)
  for ver, core in CORES.items():
    for mode in ('proxy', 'tun'):
      for rnd in range(3):
        inb = [{'type': 'mixed', 'listen': '127.0.0.1', 'listen_port': 28080}]
        if mode == 'tun': inb.append({'type': 'tun', 'interface_name': 'pr75tun', 'address': ['172.19.0.1/30'], 'mtu': 1500, 'auto_route': True, 'strict_route': True})
        cfg = {'log': {'level': 'info'}, 'inbounds': inb, 'outbounds': [dict(c, tag='n', server='127.0.0.1', server_port=21000)], 'route': {'auto_detect_interface': True}, 'experimental': {'clash_api': {'external_controller': '127.0.0.1:29090', 'secret': 'x'}}}
        off = os.path.getsize('srv.log'); t = time.time(); r = {}
        X = start(core, cfg, 'cli')
        try:
            up(29090); r['ready_s'] = round(time.time() - t, 2)
            if mode == 'tun':
                time.sleep(1.5); r['adapter'] = 'pr75tun' in ps('Get-NetAdapter | %{$_.Name}')
                r['tcp'] = curl('https://1.1.1.1/cdn-cgi/trace'); r['udp'] = dns()
            else:
                r['tcp'] = curl('-x', 'socks5h://127.0.0.1:28080', 'https://1.1.1.1/cdn-cgi/trace')
            r['alive'] = X.poll() is None
        except Exception as e: r['error'] = repr(e)
        X.kill(); X.wait(10)  # the service also ends the core with TerminateProcess
        time.sleep(1)
        r['via_proxy'] = 'connection to 1.1.1.1' in open('srv.log').read()[off:]
        clean = net()
        if clean != base: time.sleep(3); clean = net()
        r['clean'] = clean == base
        ok = r.get('tcp') == '200' and r.get('alive') and r['via_proxy'] and r['clean'] and (mode == 'proxy' or (r['adapter'] and r['udp'] >= 9))
        bad += not ok
        print('PASS' if ok else 'FAIL', f'{proto} client={ver} {mode} round={rnd+1}', r, flush=True)
        if not ok:
            print(open('cli.log').read()[-1500:]); print('NETDIFF', sorted(set(clean) ^ set(base)))
        for l in open('cli.log').read().splitlines():
            if re.match(r'(WARN|FATAL|PANIC)', l): print('  ', l)
  S.kill(); S.wait()
print('failed rounds:', bad); sys.exit(bool(bad))
