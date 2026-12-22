# Temporary: Windows check / start / stop for a sing-box pin bump. Opens no connection: no TUN,
# no outbound node, no traffic through the core. Only the loopback control port is queried.
import json, os, re, socket, subprocess, sys, tempfile, time, urllib.request
CORES = {'1.14.7': sys.argv[1], '1.14.10': sys.argv[2]}
os.chdir(tempfile.mkdtemp())
json.dump({'log': {'level': 'info'},
           'inbounds': [{'type': 'mixed', 'listen': '127.0.0.1', 'listen_port': 28080}],
           'outbounds': [{'type': 'block'}],
           'experimental': {'clash_api': {'external_controller': '127.0.0.1:29090', 'secret': 'x'}, 'cache_file': {'enabled': True, 'path': 'cache.db'}}}, open('c.json', 'w'))
def listening(p):
    try: socket.create_connection(('127.0.0.1', p), .3).close(); return True
    except OSError: return False
bad = 0
for ver, core in CORES.items():
    print(subprocess.run([core, 'version'], capture_output=True, text=True).stdout.splitlines()[0])
    c = subprocess.run([core, 'check', '-c', 'c.json'], capture_output=True, text=True)
    print('check exit', c.returncode, c.stderr); bad += c.returncode != 0
    for rnd in range(10):
        t = time.time()
        X = subprocess.Popen([core, 'run', '--disable-color', '-c', 'c.json'], stdout=subprocess.DEVNULL, stderr=open('c.log', 'w'), creationflags=0x08000000)
        while not listening(29090) and X.poll() is None and time.time() - t < 20: time.sleep(.05)
        ready = round(time.time() - t, 2)
        try: api = json.load(urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:29090/version', headers={'Authorization': 'Bearer x'}), timeout=5))['version']
        except Exception as e: api = repr(e)
        time.sleep(2); alive = X.poll() is None
        X.kill(); X.wait(10); time.sleep(.3)  # the service also ends the core with TerminateProcess
        freed = not listening(29090) and not listening(28080)
        log = [l for l in open('c.log').read().splitlines() if re.match('(WARN|ERROR|FATAL|PANIC|panic)', l)]
        ok = api == 'sing-box ' + ver and alive and freed and not log
        bad += not ok
        print('PASS' if ok else 'FAIL', ver, f'round={rnd+1} ready={ready}s api={api!r} alive={alive} ports_freed={freed}', log, flush=True)
print('failures:', bad); sys.exit(bool(bad))
# rerun
