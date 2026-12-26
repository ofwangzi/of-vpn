//! ofvpn — manual-testing CLI for ofvpn-core. Not shipped to end users.
//!
//! Usage:
//!   ofvpn parse <sub-file>
//!   ofvpn gen <sub-file> [-o config.json] [--core 1.14.4] [--rules DIR] [--cf-ips a,b] [--cf auto|none|name1,name2] [--store secrets.json] [--fake-pin IP]
//!   ofvpn fetch --store secrets.json [-o sub.txt]      (URL read from store key subscription_url)
//!   ofvpn speedtest [--samples 200] [--top 5] [--ranges file]
//!   ofvpn upload --base https://host --ips a,b --store secrets.json   (key from store key upload_key)
//!   ofvpn set-secret --store secrets.json <key>         (value read from stdin, never echoed)

use ofvpn_core::cfip::{self, CfSelection, SpeedtestOptions};
use ofvpn_core::secrets::{keys, FileStore, Secret, SecretStore};
use ofvpn_core::singbox::{generate, GenOptions};
use ofvpn_core::subscription::{fetch, parse_any};
use ofvpn_core::version::CoreVersion;
use ofvpn_core::PINNED_SING_BOX_VERSION;
use std::collections::HashMap;
use std::net::Ipv4Addr;
use std::process::ExitCode;

const USAGE: &str = "ofvpn parse|gen|fetch|speedtest|upload|set-secret (see src/main.rs header)";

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

fn parse_args(a: &[String], allowed: &[&str], max_pos: usize) -> Result<Args, String> {
    let mut pos = Vec::new();
    let mut flags = HashMap::new();
    let mut args = a.iter();
    while let Some(arg) = args.next() {
        if arg.starts_with('-') {
            if !allowed.contains(&arg.as_str()) {
                return Err(format!("unknown option {arg}"));
            }
            // Every supported option takes a value. Never consume the next flag as a filename.
            let value = args
                .next()
                .filter(|v| !v.is_empty() && !v.starts_with('-'))
                .ok_or_else(|| format!("{arg} requires a value"))?;
            flags.insert(arg.trim_start_matches('-').to_string(), value.clone());
        } else if pos.len() < max_pos {
            pos.push(arg.clone());
        } else {
            return Err("unexpected argument".into());
        }
    }
    Ok(Args { pos, flags })
}

fn ips(s: &str) -> Result<Vec<Ipv4Addr>, String> {
    s.split(',').filter(|x| !x.is_empty()).map(|x| x.trim().parse().map_err(|_| format!("bad ip {x}"))).collect()
}

fn store(a: &Args) -> Result<FileStore, String> {
    a.flags.get("store").map(FileStore::new).ok_or_else(|| "--store <file> required".to_string())
}

fn run(raw: &[String]) -> Result<(), String> {
    let cmd = raw.first().map(String::as_str).unwrap_or("help");
    let args = raw.get(1..).unwrap_or_default();
    let e = |x: ofvpn_core::Error| x.to_string();
    match cmd {
        "parse" => {
            let a = parse_args(args, &[], 1)?;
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
            let a = parse_args(args, &["-o", "--core", "--rules", "--cf-ips", "--cf", "--store", "--fake-pin"], 1)?;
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
            let a = parse_args(args, &["--store", "-o"], 0)?;
            let url = store(&a)?.get(keys::SUBSCRIPTION_URL).map_err(e)?.ok_or("subscription_url not in store")?;
            let body = fetch(&url).map_err(e)?.body;
            match a.flags.get("o") {
                Some(p) => std::fs::write(p, body).map_err(|x| x.to_string())?,
                None => println!("{body}"),
            }
        }
        "speedtest" => {
            let a = parse_args(args, &["--samples", "--top", "--ranges"], 0)?;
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
            let a = parse_args(args, &["--base", "--ips", "--store"], 0)?;
            let key = store(&a)?.get(keys::UPLOAD_KEY).map_err(e)?.ok_or("upload_key not in store")?;
            let base = a.flags.get("base").ok_or("--base required")?;
            let list = ips(a.flags.get("ips").ok_or("--ips required")?)?;
            ofvpn_core::upload::upload(base, &key, &list, &cfip::bundled_ranges()).map_err(e)?;
            println!("uploaded {} ips", list.len());
        }
        "set-secret" => {
            let a = parse_args(args, &["--store"], 1)?;
            let k = a.pos.first().ok_or("key required")?;
            let store = store(&a)?;
            let mut v = String::new();
            if std::io::stdin().read_line(&mut v).map_err(|x| x.to_string())? == 0 {
                return Err("no value on stdin".into());
            }
            store.set(k, &Secret::new(v.trim())).map_err(e)?;
            println!("stored {k}");
        }
        "help" | "-h" | "--help" => println!("{USAGE}"),
        _ => return Err(format!("unknown command {cmd}\n{USAGE}")),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_can_surround_the_positional_argument() {
        let args = ["--cf", "none", "sub file", "-o", "config.json"].map(String::from);
        let a = parse_args(&args, &["-o", "--cf"], 1).unwrap();
        assert_eq!(a.pos, ["sub file"]);
        assert_eq!(a.flags["cf"], "none");
        assert_eq!(a.flags["o"], "config.json");
        assert!(parse_args(&args, &["-o", "--cf"], 0).is_err());
    }

    #[test]
    fn bad_flags_are_reported_before_running_the_command() {
        for (args, flag) in [
            ("gen --cf", "--cf"),
            ("gen -o --rules rules", "-o"),
            ("gen --store -o out.json", "--store"),
            ("gen --rulse rules", "--rulse"),
            ("parse --core 1.14.4", "--core"),
        ] {
            let args: Vec<_> = args.split_whitespace().map(String::from).collect();
            assert!(run(&args).unwrap_err().contains(flag), "{args:?}");
        }
    }
}
