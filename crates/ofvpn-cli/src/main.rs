//! ofvpn-dev — manual-testing CLI for ofvpn-core. Not shipped to end users.
//!
//! Usage:
//!   ofvpn-dev parse <sub-file>
//!   ofvpn-dev gen <sub-file> [-o config.json] [--core 1.14.4] [--rules DIR] [--cf-ips a,b] [--cf auto|none|name1,name2] [--store secrets.json] [--fake-pin IP]
//!   ofvpn-dev fetch --store secrets.json [-o sub.txt]      (URL read from store key subscription_url)
//!   ofvpn-dev speedtest [--samples 200] [--top 5] [--ranges file]
//!   ofvpn-dev upload --base https://host --ips a,b --store secrets.json   (key from store key upload_key)
//!   ofvpn-dev set-secret --store secrets.json <key>         (value read from stdin, never echoed)
//! Cage commands use the separately installed ofvpn-run helper.

use ofvpn_core::cfip::{self, CfSelection, SpeedtestOptions};
use ofvpn_core::secrets::{keys, FileStore, Secret, SecretStore};
use ofvpn_core::singbox::{generate, GenOptions};
use ofvpn_core::subscription::{fetch, parse_any};
use ofvpn_core::version::CoreVersion;
use ofvpn_core::PINNED_SING_BOX_VERSION;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

struct Args {
    pos: Vec<String>,
    flags: HashMap<String, String>,
}

fn parse_args(a: &[String]) -> Args {
    let mut pos = Vec::new();
    let mut flags = HashMap::new();
    let mut i = 0;
    while i < a.len() {
        if let Some(k) = a[i].strip_prefix("--").or_else(|| a[i].strip_prefix('-')) {
            let v = a.get(i + 1).cloned().unwrap_or_default();
            flags.insert(k.to_string(), v);
            i += 2;
        } else {
            pos.push(a[i].clone());
            i += 1;
        }
    }
    Args { pos, flags }
}

fn ips(s: &str) -> Result<Vec<Ipv4Addr>, String> {
    s.split(',').filter(|x| !x.is_empty()).map(|x| x.trim().parse().map_err(|_| format!("bad ip {x}"))).collect()
}

fn store(a: &Args) -> Result<FileStore, String> {
    a.flags.get("store").map(FileStore::new).ok_or_else(|| "--store <file> required".to_string())
}

fn run(raw: &[String]) -> Result<(), String> {
    let cmd = raw.first().map(String::as_str).unwrap_or("help");
    let a = parse_args(raw.get(1..).unwrap_or_default());
    let e = |x: ofvpn_core::Error| x.to_string();
    match cmd {
        "parse" => {
            let body = std::fs::read_to_string(a.pos.first().ok_or("sub file required")?).map_err(|x| x.to_string())?;
            let (fmt, r) = parse_any(&body).map_err(e)?;
            eprintln!("format: {fmt:?}");
            for n in &r.nodes {
                println!(
                    "{:<24} {:<11} {:<10} {}:{} cf_capable={} insecure={}",
                    n.name,
                    n.protocol(),
                    n.group(),
                    n.server,
                    n.port,
                    n.is_cf_capable(),
                    n.is_insecure()
                );
            }
            for w in &r.warnings {
                eprintln!("warn: {w}");
            }
        }
        "gen" => {
            let body = std::fs::read_to_string(a.pos.first().ok_or("sub file required")?).map_err(|x| x.to_string())?;
            let (_, r) = parse_any(&body).map_err(e)?;
            let core = CoreVersion::parse(a.flags.get("core").map(String::as_str).unwrap_or(PINNED_SING_BOX_VERSION))
                .ok_or("bad --core version")?;
            let secret = match a.flags.get("store") {
                Some(p) => FileStore::new(p).clash_secret().map_err(e)?,
                None => Secret::random_hex32(),
            };
            let rules = a.flags.get("rules").cloned().unwrap_or_else(|| "rules".into());
            let sel = match a.flags.get("cf").map(String::as_str) {
                None | Some("auto") => CfSelection::Auto,
                Some("none") => CfSelection::None,
                Some(list) => CfSelection::Only(list.split(',').map(String::from).collect()),
            };
            let cf_ips = ips(a.flags.get("cf-ips").map(String::as_str).unwrap_or(""))?;
            let nodes = cfip::expand(&r.nodes, &sel, &cf_ips);
            let mut o = GenOptions::new(core, secret, rules);
            // The app pins node names through foreign DoH before generating (unpinned nodes are
            // skipped). Offline / test use: `--fake-pin <ip>` pins every name to that IP.
            if let Some(ip) = a.flags.get("fake-pin") {
                let ip: std::net::IpAddr = ip.parse().map_err(|_| "bad --fake-pin ip")?;
                for n in &nodes {
                    if n.server.parse::<std::net::IpAddr>().is_err() {
                        o.pinned_ips.insert(n.server.to_ascii_lowercase(), ip);
                    }
                }
            }
            let g = generate(&nodes, &o).map_err(e)?;
            for w in r.warnings.iter().chain(&g.warnings) {
                eprintln!("warn: {w}");
            }
            let violations = ofvpn_core::killswitch::audit(&g.config);
            if !violations.is_empty() {
                return Err(format!("kill-switch audit failed: {violations:?}"));
            }
            let out = serde_json::to_string_pretty(&g.config).map_err(|x| x.to_string())?;
            match a.flags.get("o") {
                Some(p) => std::fs::write(p, out).map_err(|x| x.to_string())?,
                None => println!("{out}"),
            }
            eprintln!("{} node outbounds", g.node_tags.len());
        }
        "fetch" => {
            let url = store(&a)?.get(keys::SUBSCRIPTION_URL).map_err(e)?.ok_or("subscription_url not in store")?;
            let body = fetch(&url).map_err(e)?.body;
            match a.flags.get("o") {
                Some(p) => std::fs::write(p, body).map_err(|x| x.to_string())?,
                None => println!("{body}"),
            }
        }
        "speedtest" => {
            let ranges = match a.flags.get("ranges") {
                Some(p) => cfip::parse_ranges(&std::fs::read_to_string(p).map_err(|x| x.to_string())?).map_err(e)?,
                None => cfip::bundled_ranges(),
            };
            let mut o = SpeedtestOptions::default();
            if let Some(s) = a.flags.get("samples") {
                o.samples = s.parse().map_err(|_| "bad --samples")?;
            }
            if let Some(s) = a.flags.get("top") {
                o.top = s.parse().map_err(|_| "bad --top")?;
            }
            for r in cfip::speedtest(&ranges, &o) {
                let mbps = r.download_bps.map(|b| format!("{:.1} Mbit/s", b as f64 * 8.0 / 1e6)).unwrap_or("-".into());
                println!("{:<16} {:>8.2} ms  {}", r.ip, r.latency_us as f64 / 1000.0, mbps);
            }
        }
        "upload" => {
            let key = store(&a)?.get(keys::UPLOAD_KEY).map_err(e)?.ok_or("upload_key not in store")?;
            let base = a.flags.get("base").ok_or("--base required")?;
            let list = ips(a.flags.get("ips").ok_or("--ips required")?)?;
            ofvpn_core::upload::upload(base, &key, &list, &cfip::bundled_ranges()).map_err(e)?;
            println!("uploaded {} ips", list.len());
        }
        "set-secret" => {
            let k = a.pos.first().ok_or("key required")?;
            let mut v = String::new();
            std::io::stdin().read_line(&mut v).map_err(|x| x.to_string())?;
            store(&a)?.set(k, &Secret::new(v.trim())).map_err(e)?;
            println!("stored {k}");
        }
        "run" => return Err("Use the installed ofvpn-run helper for a verified CLI session".into()),
        _ => {
            println!("ofvpn-dev parse|gen|fetch|speedtest|upload|set-secret (see src/main.rs header)");
        }
    }
    Ok(())
}

#[test]
fn developer_binary_has_no_cage_launcher() {
    let args = ["run", "work", "--", "test-program"].map(String::from);
    assert!(run(&args).unwrap_err().contains("ofvpn-run"));
}
