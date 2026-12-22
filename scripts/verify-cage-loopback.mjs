// Runs a pinned core as an ordinary child with loopback-only inbounds and mock exits.
// No Windows service, system proxy, DNS, external traffic, TUN or firewall changes.
import assert from 'node:assert/strict';
import { spawn, execFileSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { existsSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { join, resolve } from 'node:path';
import { setTimeout as wait } from 'node:timers/promises';
import { fileURLToPath } from 'node:url';

const root = resolve(fileURLToPath(new URL('..', import.meta.url)));
const win = process.platform === 'win32';
const name = win ? 'sing-box.exe' : 'sing-box';
const exe = join(root, 'bin', name);
const hash = createHash('sha256').update(readFileSync(exe)).digest('hex');
const lock = readFileSync(join(root, 'scripts/assets.lock'), 'utf8').split(/\r?\n/);
assert.equal(hash, lock.find(l => l.startsWith((win ? name : 'sing-box-linux-bin') + ' '))?.trim().split(/\s+/)[2]);
const fixtureDir = process.argv[2] ?? execFileSync(process.execPath, [join(root,'scripts/check-configs.mjs')],
  {encoding:'utf8', cwd:root, windowsHide:true}).match(/^Fixtures: (.+)$/m)?.[1];
assert.ok(fixtureDir);
const fixture = JSON.parse(readFileSync(join(fixtureDir, 'cage-proxy-multi.json'), 'utf8'));
assert.equal(fixture.experimental.cache_file, undefined);
const dir = mkdtempSync(join(root, 'target/cage-loopback-'));
const host = '127.0.0.1';
const tag = 'cage-out-claude', other = 'cage-out-codex', probe = 'cage-probe', block = 'cage-block';
const servers = [], sockets = new Set(), hits = [];
let child, stderr = '', controller;
async function listen(server) {
  servers.push(server);
  server.on('connection', s => {
    sockets.add(s);
    s.on('error', () => {});
    s.on('close', () => sockets.delete(s));
  });
  server.listen(0,host);
  await once(server,'listening');
  return server.address().port;
}

// Each endpoint terminates the CONNECT itself and returns its own label. It never forwards.
async function mockExit(label) {
  const server = createServer();
  server.on('connect', (req, socket, head) => {
    if (req.url !== '127.0.0.1:18080') return socket.destroy();
    socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    let request = head.toString();
    const read = data => {
      request += data.toString();
      if (!request.includes('\r\n\r\n')) return;
      socket.removeListener('data', read);
      const path = request.split(' ')[1];
      hits.push({label,path});
      if (path === '/hold') {
        socket.write('HTTP/1.1 200 OK\r\nContent-Length: 10000\r\n\r\n' + label);
      } else socket.end('HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 1\r\n\r\n'+label);
    };
    socket.on('data', read);
    read('');
  });
  return listen(server);
}

function http(port, path, method='GET', body, headers={}) {
  return new Promise((ok,fail) => {
    const req = request({host,port,path,method,headers,agent:false,timeout:2500}, res => {
      let data = '';
      res.on('data', buf => {data += buf;});
      res.on('end', () => ok({status:res.statusCode, data}));
      res.on('error', fail);
    });
    req.on('error',fail);
    req.on('timeout', () => req.destroy(new Error('request timeout')));
    req.end(body);
  });
}
const secret = randomBytes(32).toString('hex');
async function api(path, value) {
  const {status,data} = await http(controller, path, value ? 'PUT' : 'GET', value && JSON.stringify(value),
    {Authorization:'Bearer '+secret,'Content-Type':'application/json'});
  assert.ok(status >= 200 && status < 300, path + ' returned ' + status);
  return data && JSON.parse(data);
}
const group = name => '/proxies/' + encodeURIComponent(name);
const current = async name => (await api(group(name))).now;
async function select(name, target) {
  await api(group(name), {name:target});
  assert.equal(await current(name), target);
}
async function until(predicate, why) {
  for(let i=0;i<80;i++) {
    if(child?.exitCode != null) throw new Error('core exited '+child.exitCode+': '+stderr);
    if(await predicate()) return;
    await wait(50);
  }
  throw new Error(why+' '+stderr);
}
async function start(config) {
  writeFileSync(join(dir,'config.json'), JSON.stringify(config));
  stderr = '';
  child = spawn(exe,['run','--disable-color','-c','config.json'],{cwd:dir,windowsHide:true,stdio:['ignore','ignore','pipe']});
  child.stderr.on('data',data => {stderr = (stderr + data).slice(-1000);});
  await until(async () => {
    try { return !!(await api('/version')).version; } catch {return false;}
  }, 'controller unavailable');
}
async function stop() {
  if(child && child.exitCode == null && child.signalCode == null) {
    const exited = once(child,'exit');
    child.kill();
    await exited;
  }
  child = undefined;
}
const target = 'http://127.0.0.1:18080/';
async function positive(port, path, label) {
  const res = await http(port, target+path);
  assert.equal(res.status,200);
  assert.equal(res.data,label);
}
async function negative(port, path) {
  const before = hits.length;
  try {
    const res = await http(port, target+path);
    assert.ok(res.status >= 400, 'unexpected response '+res.status);
  } catch(e) {
    if(!['ECONNRESET','EPIPE'].includes(e.code)) throw e;
  }
  await wait(80);
  assert.equal(hits.length, before, 'unexpected mock exit request');
  assert.equal(await current(tag),block);
}
try {
  const A=await mockExit('A'), B=await mockExit('B'), C=await mockExit('C');
  const first = servers.length;
  controller = await listen(createServer());
  const ports = {};
  const inbounds = [];
  for (const inbound of fixture.inbounds) {
    assert.equal(inbound.type,'mixed');
    assert.equal(inbound.listen,host);
    ports[inbound.tag]=await listen(createServer());
    inbounds.push({type:'mixed',listen:host,tag:inbound.tag,listen_port:ports[inbound.tag]});
  }
  const plain = ports['mixed-in'], cage = ports['cage-in-claude'], cage2=ports['cage-in-codex'], check=ports['cage-probe-in'];
  assert.ok(plain && cage && cage2 && check);
  const selectors = fixture.outbounds.filter(o=>o.type==='selector');
  const members = new Set(selectors.flatMap(o=>o.outbounds));
  members.delete(block);
  const b = selectors.find(s=>s.tag===tag).outbounds.find(t=>t!==block);
  const a = selectors.find(s=>s.tag===other).outbounds.find(t=>t!==block);
  const outbounds = [...members].map(t=>({
    type:'http',tag:t,server:host,server_port:t===b ? B : t==='CF-WS' ? C : A
  }));
  outbounds.push(...selectors,{type:'block',tag:block});
  const rules = fixture.route.rules.filter(r=>r.action==='sniff' || r.inbound?.some(t=>t.startsWith('cage-')));
  const cfg = {inbounds,outbounds,route:{rules,final:'proxy'},
    experimental:{clash_api:{external_controller:host+':'+controller,secret}}};
  for (const s of servers.splice(first)) s.close();
  // Prior-version control: seed a real open selector in this disposable working directory.
  const legacy = structuredClone(cfg);
  legacy.experimental.cache_file={enabled:true,path:'cache.db'};
  await start(legacy);
  await select(tag,b);
  await positive(cage,'legacy','B');
  await wait(200);
  await stop();
  assert.ok(existsSync(join(dir,'cache.db')));
  await start(legacy);
  assert.equal(await current(tag),b,'legacy cache positive control failed');
  await stop();
  console.log('PASS prior cache really restores the open selector');
  await start(cfg);
  await positive(plain,'baseline','A');
  await negative(cage,'before-open');
  console.log('PASS new policy ignores existing cache, blocked before verification');
  await select(tag,b);
  await select(other,a);
  await positive(cage,'open','B');
  await positive(cage2,'other','A');
  await select('proxy','CF-WS');
  await positive(plain,'switched','C');
  await select(probe,a);
  await Promise.all([positive(check,'probe','A'),positive(cage,'manual','B')]);
  assert.equal(await current(tag),b);
  console.log('PASS main A to C, probe and second cage A, first cage remains B');
  const hold = request({host, port:cage,path:target+'hold',agent:false});
  hold.on('error',()=>{});
  let closed=false;
  hold.on('close',()=>{closed=true;});
  hold.end();
  const snapshot = async () => (await api('/connections')).connections;
  await until(async()=>hits.some(h=>h.path==='/hold') && (await snapshot())?.some(c=>c.chains.includes(tag)), 'missing live cage chain');
  await select(tag,block);
  await until(async()=>closed && !(await snapshot())?.some(c=>c.chains.includes(tag)), 'old connection survived');
  assert.ok(Array.isArray(await snapshot()), 'empty connection snapshot is not an array');
  await negative(cage,'after-seal');
  await positive(cage2,'other-still-live','A');
  console.log('PASS old stream closed, no post-block request, second cage still live');
  await select(tag,b);
  await positive(cage,'reopened','B');
  await stop();
  await start(cfg);
  await negative(cage,'after-restart');
  await positive(plain,'control','A');
  assert.ok(!hits.some(h=>['/before-open','/after-seal','/after-restart'].includes(h.path)));
  console.log('PASS restart without a new probe stays blocked. Mock responses:',hits.length);
} finally {
  await stop();
  for (const s of sockets) s.destroy();
  for (const s of servers) s.close();
}
