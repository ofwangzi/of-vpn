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
use std::io::Write;
use std::net::Ipv4Addr;
use std::process::ExitCode;

const USAGE: &str = "ofvpn parse|gen|fetch|speedtest|upload|set-secret (see src/main.rs header)";

fn main() -> ExitCode {
    let args: Result<Vec<_>, _> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().map_err(|_| "argument is not valid UTF-8".to_string()))
        .collect();
    match args.and_then(|a| run(&a)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(std::io::stderr(), "error: {e}");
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
                .filter(|v| !v.trim().is_empty() && !v.starts_with('-'))
                .ok_or_else(|| format!("{arg} requires a value"))?;
            flags.insert(arg.trim_start_matches('-').to_string(), value.clone());
        } else if arg.trim().is_empty() {
            return Err("empty argument".into());
        } else if pos.len() < max_pos {
            pos.push(arg.clone());
        } else {
            return Err("unexpected argument".into());
        }
    }
    Ok(Args { pos, flags })
}

fn ips(s: &str) -> Result<Vec<Ipv4Addr>, String> {
    s.split(',')
        .map(str::trim)
        .map(|x| {
            if x.is_empty() {
                return Err("empty ip in list".into());
            }
            x.parse().map_err(|_| format!("bad ip {x}"))
        })
        .collect()
}

fn store(a: &Args) -> Result<FileStore, String> {
    a.flags.get("store").map(FileStore::new).ok_or_else(|| "--store <file> required".to_string())
}

fn run(raw: &[String]) -> Result<(), String> {
    let cmd = raw.first().map(String::as_str).unwrap_or("help");
    let args = raw.get(1..).unwrap_or_default();
    let e = |x: ofvpn_core::Error| x.to_string();
    let mut out = std::io::stdout().lock();
    let output_error = |x: std::io::Error| format!("writing stdout: {x}");
    match cmd {
        "parse" => {
            let a = parse_args(args, &[], 1)?;
            let body = std::fs::read_to_string(a.pos.first().ok_or("sub file required")?).map_err(|x| x.to_string())?;
            let (fmt, r) = parse_any(&body).map_err(e)?;
            let _ = writeln!(std::io::stderr(), "format: {fmt:?}");
            for n in &r.nodes {
                writeln!(
                    out,
                    "{:<24} {:<11} {:<10} {} cf_capable={} insecure={}",
                    n.name,
                    n.protocol(),
                    n.group(),
                    n.endpoint(),
                    n.is_cf_capable(),
                    n.is_insecure()
                )
                .map_err(output_error)?;
            }
            for w in &r.warnings {
                let _ = writeln!(std::io::stderr(), "warn: {w}");
            }
            if r.nodes.is_empty() {
                return Err("no supported nodes in subscription".into());
            }
        }
        "gen" => {
            let a = parse_args(args, &["-o", "--core", "--rules", "--cf-ips", "--cf", "--store", "--fake-pin"], 1)?;
            let body = std::fs::read_to_string(a.pos.first().ok_or("sub file required")?).map_err(|x| x.to_string())?;
            let (_, r) = parse_any(&body).map_err(e)?;
            for w in &r.warnings {
                let _ = writeln!(std::io::stderr(), "warn: {w}");
            }
            if r.nodes.is_empty() {
                return Err("no supported nodes in subscription".into());
            }
            let core = CoreVersion::parse(a.flags.get("core").map(String::as_str).unwrap_or(PINNED_SING_BOX_VERSION))
                .ok_or("bad --core version")?;
            let rules = a.flags.get("rules").cloned().unwrap_or_else(|| "rules".into());
            let sel = match a.flags.get("cf").map(String::as_str) {
                None | Some("auto") => CfSelection::Auto,
                Some("none") => CfSelection::None,
                Some(list) => CfSelection::Only(list.split(',').map(String::from).collect()),
            };
            let cf_ips = a.flags.get("cf-ips").map(|list| ips(list)).transpose()?.unwrap_or_default();
            let fake_pin = a.flags.get("fake-pin").map(|ip| ip.parse().map_err(|_| "bad --fake-pin ip")).transpose()?;
            let secret = match a.flags.get("store") {
                Some(p) => FileStore::new(p).clash_secret().map_err(e)?,
                None => Secret::random_hex32(),
            };
            let nodes = cfip::expand(&r.nodes, &sel, &cf_ips);
            let mut o = GenOptions::new(core, secret, rules);
            // The app pins node names through foreign DoH before generating (unpinned nodes are
            // skipped). Offline / test use: `--fake-pin <ip>` pins every name to that IP.
            if let Some(ip) = fake_pin {
                for n in &nodes {
                    if n.server.parse::<std::net::IpAddr>().is_err() {
                        o.pinned_ips.insert(n.server.to_ascii_lowercase(), ip);
                    }
                }
            }
            let g = generate(&nodes, &o).map_err(e)?;
            for w in &g.warnings {
                let _ = writeln!(std::io::stderr(), "warn: {w}");
            }
            let violations = ofvpn_core::killswitch::audit(&g.config);
            if !violations.is_empty() {
                return Err(format!("kill-switch audit failed: {violations:?}"));
            }
            let json = serde_json::to_string_pretty(&g.config).map_err(|x| x.to_string())?;
            match a.flags.get("o") {
                Some(p) => std::fs::write(p, json).map_err(|x| x.to_string())?,
                None => writeln!(out, "{json}").map_err(output_error)?,
            }
            let _ = writeln!(std::io::stderr(), "{} node outbounds", g.node_tags.len());
        }
        "fetch" => {
            let a = parse_args(args, &["--store", "-o"], 0)?;
            let url = store(&a)?.get(keys::SUBSCRIPTION_URL).map_err(e)?.ok_or("subscription_url not in store")?;
            let body = fetch(&url).map_err(e)?.body;
            match a.flags.get("o") {
                Some(p) => std::fs::write(p, body).map_err(|x| x.to_string())?,
                None => writeln!(out, "{body}").map_err(output_error)?,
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
                // Sampling distinct IPv4 addresses cannot use a count beyond the IPv4 space.
                o.samples = s.parse::<u32>().ok().filter(|n| *n > 0).ok_or("bad --samples")? as usize;
            }
            if let Some(s) = a.flags.get("top") {
                o.top = s.parse().ok().filter(|n| *n > 0).ok_or("bad --top")?;
            }
            for r in cfip::speedtest(&ranges, &o) {
                let mbps = r.download_bps.map(|b| format!("{:.1} Mbit/s", b as f64 * 8.0 / 1e6)).unwrap_or("-".into());
                writeln!(out, "{:<16} {:>8.2} ms  {}", r.ip, r.latency_us as f64 / 1000.0, mbps)
                    .map_err(output_error)?;
            }
        }
        "upload" => {
            let a = parse_args(args, &["--base", "--ips", "--store"], 0)?;
            let key = store(&a)?.get(keys::UPLOAD_KEY).map_err(e)?.ok_or("upload_key not in store")?;
            let base = a.flags.get("base").ok_or("--base required")?;
            let list = ips(a.flags.get("ips").ok_or("--ips required")?)?;
            ofvpn_core::upload::upload(base, &key, &list, &cfip::bundled_ranges()).map_err(e)?;
            writeln!(out, "uploaded {} ips", list.len()).map_err(output_error)?;
        }
        "set-secret" => {
            let a = parse_args(args, &["--store"], 1)?;
            let k = a.pos.first().ok_or("key required")?;
            let store = store(&a)?;
            let mut v = String::new();
            std::io::stdin().read_line(&mut v).map_err(|x| x.to_string())?;
            if v.trim().is_empty() {
                return Err("no value on stdin".into());
            }
            store.set(k, &Secret::new(v.trim())).map_err(e)?;
            writeln!(out, "stored {k}").map_err(output_error)?;
        }
        "help" | "-h" | "--help" => writeln!(out, "{USAGE}").map_err(output_error)?,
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
