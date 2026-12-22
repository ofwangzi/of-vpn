// Offline review companion for docs/CageV2-Review.md. No service startup or firewall changes.
// node scripts/review-cage-v2.mjs [repository-root]. Exit 0 = assertions pass, 1 = findings, 2 = setup error.
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, mkdtempSync, writeFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = fileURLToPath(new URL('..', import.meta.url));
const root = resolve(process.argv[2] || (existsSync(join(here, 'Cargo.toml')) ? here : process.cwd()));
const cargo = process.env.CARGO || 'cargo';
let findings = 0;
function run(exe, args, allowFailure = false) {
  const result = spawnSync(exe, args, { cwd: root, encoding: 'utf8', windowsHide: true, timeout: 240000,
    maxBuffer: 16 * 1024 * 1024 });
  if (result.error || result.status === null || (!allowFailure && result.status !== 0)) {
    throw result.error || new Error(result.stderr || 'No exit status');
  }
  return result;
}

const manifest = `[package]
name = "ofvpn-cage-review"
version = "0.0.0"
edition = "2021"
publish = false
[workspace]
[dependencies]
ofvpn-core = { path = "../../crates/ofvpn-core" }
ofvpn-service = { path = "../../crates/ofvpn-service" }
serde_json = "1"
[[bin]]
name = "ofvpn-review-check"
path = "check.rs"
[[bin]]
name = "ofvpn-review-cli"
path = "../../crates/ofvpn-cli/src/bin/ofvpn-run.rs"
`;

const check = String.raw`use ofvpn_core::{
    cage::{Cage, CageMode, CageEgress, CageInstance},
    env_check::{AI_PROBE_TARGETS, EvalContext, PlatformProbe, parse_ipwho, evaluate_report},
    singbox::{GenOptions, generate}, subscription::parse_subscription, secrets::Secret, version::CoreVersion,
};
use ofvpn_service::{supervisor::validate_config, fwplan::*};
use std::path::Path;

fn verdict(name: &str, ok: bool, detail: &str) {
    println!("{} {name} | {detail}", if ok { "PASS" } else { "FINDING" });
}

fn main() {
    let app = r"C:\Review\Cursor.exe";
    let cage = Cage {
        id: "cursor".into(), enabled: true, process_bound: true, mode: CageMode::DesktopApp,
        app_path: Some(app.into()), egress: CageEgress::Node("A".into()),
        pinned_ip: Some("203.0.113.10".parse().unwrap()), ..Default::default()
    };
    let nodes = parse_subscription("trojan://dummy@198.51.100.9:443#A\ntrojan://dummy@198.51.100.10:443#B").unwrap().nodes;
    let mut o = GenOptions::new(CoreVersion::parse("1.14.7").unwrap(), Secret::random_hex32(), "rules");
    o.tun = true;
    o.mixed_port = Some(17890);
    o.cages = vec![CageInstance {cage: cage.clone(), port: 24001}];
    o.cage_probe_port = Some(24002);
    let cfg = generate(&nodes, &o).unwrap().config;
    let validate = |v: &serde_json::Value| validate_config(v, Path::new("rules"), false);
    validate(&cfg).expect("valid control config failed");
    let path_count = |c: &serde_json::Value| c["route"]["rules"].as_array().unwrap()
        .iter().filter(|r|r.get("process_path").is_some()).count();
    assert!(path_count(&cfg)>0, "fixture did not produce a desktop route");
    println!("CONTROL TUN+mixed accepted, desktop rules={}, cache={}",path_count(&cfg),
        cfg["experimental"]["cache_file"]["enabled"]);
    let mut stripped = cfg.clone();
    stripped["route"]["rules"].as_array_mut().unwrap()
        .retain(|r| !(r["action"]=="reject" && r.get("process_path").is_some()));
    verdict("R1", validate(&stripped).is_err(), "must reject loss of desktop IPv6/QUIC protections");
    stripped["route"]["rules"].as_array_mut().unwrap().retain(|r|r.get("process_path").is_none());
    let b = ofvpn_service::supervisor::Binding {
        app_cages: vec![ofvpn_core::ipc::DesktopBinding { id: "cursor".into(), path: app.into() }],
        ..Default::default()
    };
    let check = |c| ofvpn_service::supervisor::validate_desktop_bindings(c, &b);
    verdict("BIND", check(&cfg).is_ok() && check(&stripped).is_err(), "Start must reject a missing application policy");
    verdict("CACHE", cfg["experimental"].get("cache_file").is_none(), "no restored selectors");
    let rules = desktop_app_guard(Path::new(app), &tun_nets(&cfg));
    let high_loopback = rules.iter().any(|r|r.permit && r.weight > WEIGHT_CAGE_BLOCK &&
        r.conds.iter().any(|c|matches!(c,Cond::Loopback)) &&
        !r.conds.iter().any(|c|matches!(c,Cond::RemotePort(_))));
    verdict("R2", !high_loopback, "broad desktop loopback allow must not outrank protected port denials");
    o.tun=false;
    match generate(&nodes,&o) {
        Err(_) => println!("OBSERVE proxy-only desktop config rejected by generator"),
        Ok(g) => println!("OBSERVE proxy-only desktop config: accepted={}, desktop rules={}",
            validate(&g.config).is_ok(), path_count(&g.config)),
    }
    for (name, tun, same, failures) in [
        ("R3", true, true, true), ("R4", true, false, false),
        ("R5", true, false, true), ("R6", false, false, true)
    ] {
        let platforms = AI_PROBE_TARGETS.iter().map(|&(id,name,url)| PlatformProbe {
            id:id.into(), name:name.into(), url:url.into(),
            status: if failures {"error"} else {"ok"}.into(),
            http_status: if failures {None} else {Some(200)}, latency_ms: None,
            detail_code: if failures {"envCheck.platform.unreachable"} else {"envCheck.platform.reachable"}.into()
        }).collect();
        let ip = if same {"203.0.113.10"} else {"203.0.113.11"};
        let exit = parse_ipwho(&serde_json::json!({"ip":ip,"country_code":"US",
            "connection":{"org":"Example Company"}}).to_string()).unwrap();
        let report = evaluate_report(EvalContext {target:"cursor", checked_at:0, exit:Some(exit), platforms,
            cage:Some(&cage), tun_active:tun, dns_hijack:false, ipv6_blocked:true, cage_open:true});
        verdict(name, report.overall!="good", &format!("tun={tun}, sameIP={same}, allProbeErrors={failures}, httpCoverage={}, overall={}",
            report.score, report.overall));
        if name=="R5" {
            let org_type = &report.exit.as_ref().unwrap().ip_type;
            verdict("R7", org_type!="residential", &format!("unknown operator classified as {org_type}"));
        }
    }
}
`;

try {
  for (const f of ['Cargo.lock', 'crates/ofvpn-service/Cargo.toml', 'crates/ofvpn-cli/src/bin/ofvpn-run.rs']) {
    if (!existsSync(join(root, f))) throw new Error('Pass the ofVPN repository root as the first argument.');
  }
  const target = join(root, 'target');
  mkdirSync(target, { recursive: true });
  const dir = mkdtempSync(join(target, 'review-cage-'));
  const toml = join(dir, 'Cargo.toml');
  copyFileSync(join(root, 'Cargo.lock'), join(dir, 'Cargo.lock'));
  writeFileSync(toml, manifest);
  writeFileSync(join(dir, 'check.rs'), check);
  const build = run(cargo, ['build', '--offline', '--manifest-path', toml, '--target-dir', target,
    '--message-format=json-render-diagnostics', '--bins']);
  const bins = new Map();
  for (const line of build.stdout.trim().split(/\r?\n/)) {
    const msg = JSON.parse(line);
    if (msg.reason === 'compiler-artifact' && msg.executable) bins.set(msg.target.name, msg.executable);
  }
  const result = run(bins.get('ofvpn-review-check'), []);
  process.stdout.write(result.stdout);
  findings += (result.stdout.match(/^FINDING /gm) || []).length;
  const settings = join(dir, 'fixture.json');
  writeFileSync(settings, JSON.stringify({ cages: [{ id: 'cli-review', mode: 'cli', enabled: true,
    alignEnv: false, processBound: false, egress: { node: 'A' } }], cagePorts: { 'cli-review': 41083 } }));
  // Only a local child that prints a constant. No real account, agent, listener, or network request.
  const cli = run(bins.get('ofvpn-review-cli'), ['cli-review', '--config', settings, '--',
    process.execPath, '-e', 'console.log("REVIEW_CHILD_STARTED")'], true);
  if (cli.stdout.includes('REVIEW_CHILD_STARTED')) {
    findings++;
    console.log('FINDING R8 | CLI launched a child from a disk-only port without a verified session');
  } else if (cli.status !== 0 && cli.stderr.includes('invalid CLI arguments')) {
    const unit = run(cargo, ['test', '--locked', '--offline', '-p', 'ofvpn-cli', '--bin', 'ofvpn-run', '--', 'cage_runner_requires_live_port_and_passes_literal_args']);
    if (!unit.stdout.includes('1 passed')) throw new Error('CLI positive control missing');
    console.log('PASS R8 | disk-only launch rejected. Injected live port accepted by command builder. Installed pipe not tested.');
  } else throw new Error('CLI completed without running the sentinel');
  console.log('Findings: ' + findings + '. OBSERVE entries are not verified passes. No live enforcement was tested.');
  process.exitCode = findings ? 1 : 0;
} catch (error) {
  console.error('SETUP ERROR', error.message);
  process.exitCode = 2;
}
