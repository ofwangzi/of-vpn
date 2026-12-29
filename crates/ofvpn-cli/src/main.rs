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
use std::io::{BufRead, Write};
use std::net::Ipv4Addr;
use std::path::Path;
use std::process::ExitCode;

const USAGE: &str = "ofvpn parse|gen|fetch|speedtest|upload|set-secret (see src/main.rs header)";

fn main() -> ExitCode {
    cli(
        std::env::args_os().skip(1),
        &mut std::io::stdin().lock(),
        &mut std::io::stdout().lock(),
        &mut std::io::stderr().lock(),
    )
}

fn cli(
    args: impl Iterator<Item = std::ffi::OsString>,
    input: &mut dyn BufRead,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> ExitCode {
    let args: Result<Vec<_>, _> =
        args.map(|arg| arg.into_string().map_err(|_| "argument is not valid UTF-8".to_string())).collect();
    match args.and_then(|a| run(&a, input, out, err)).and_then(|()| out.flush().map_err(output_error)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            let _ = writeln!(err, "error: {e}");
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
                let flag = arg.split('=').next().unwrap_or(arg);
                return Err(format!("unknown option {}", flag.escape_default()));
            }
            let key = arg.trim_start_matches('-');
            if flags.contains_key(key) {
                return Err(format!("duplicate option {arg}"));
            }
            // Every supported option takes a value. Never consume the next flag as a filename.
            let value = args
                .next()
                .filter(|v| !v.trim().is_empty() && !v.starts_with('-'))
                .ok_or_else(|| format!("{arg} requires a value"))?;
            flags.insert(key.to_owned(), value.clone());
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
            x.parse().map_err(|_| format!("bad ip {}", x.escape_default()))
        })
        .collect()
}

fn store(a: &Args) -> Result<FileStore, String> {
    a.flags.get("store").map(FileStore::new).ok_or_else(|| "--store <file> required".to_string())
}

fn output_error(e: std::io::Error) -> String {
    format!("writing stdout: {e}")
}

fn read_text(path: &str) -> Result<String, String> {
    let mut body = std::fs::read_to_string(path).map_err(|e| format!("reading {path:?}: {e}"))?;
    if body.starts_with('\u{feff}') {
        body.remove(0);
    }
    Ok(body)
}

fn cf_selection(value: Option<&str>) -> Result<CfSelection, String> {
    match value.map(str::trim) {
        None | Some("auto") => Ok(CfSelection::Auto),
        Some("none") => Ok(CfSelection::None),
        Some(list) => {
            let mut names = Vec::new();
            for name in list.split(',').map(str::trim) {
                if name.is_empty() {
                    return Err("empty name in --cf list".into());
                }
                names.push(name.to_owned());
            }
            Ok(CfSelection::Only(names))
        }
    }
}

// Protect both existing files and a store that gen would create before output.
fn check_output(a: &Args) -> Result<(), String> {
    let Some(output) = a.flags.get("o") else { return Ok(()) };
    let resolve = |s: &str| {
        let path = Path::new(s);
        path.canonicalize()
            .or_else(|_| {
                let absolute = std::path::absolute(path)?;
                match (absolute.parent(), absolute.file_name()) {
                    (Some(dir), Some(name)) => dir.canonicalize().map(|dir| dir.join(name)),
                    _ => Ok(absolute),
                }
            })
            .map_err(|e| format!("resolving {s:?}: {e}"))
    };
    let dest = resolve(output)?;
    if dest.is_dir() {
        return Err("-o requires a file, found a directory".into());
    }
    for input in a.pos.iter().chain(a.flags.get("store")) {
        let source = resolve(input)?;
        #[cfg(windows)]
        let same = dest.as_os_str().eq_ignore_ascii_case(source.as_os_str());
        #[cfg(not(windows))]
        let same = dest == source;
        #[cfg(unix)]
        let same = same || {
            use std::os::unix::fs::MetadataExt;
            match (dest.metadata(), source.metadata()) {
                (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
                _ => false,
            }
        };
        if same {
            return Err("-o would overwrite the subscription input or --store".into());
        }
    }
    Ok(())
}

fn run(raw: &[String], input: &mut dyn BufRead, out: &mut dyn Write, err: &mut dyn Write) -> Result<(), String> {
    let cmd = raw.first().map(String::as_str).unwrap_or("help");
    let args = raw.get(1..).unwrap_or_default();
    let e = |x: ofvpn_core::Error| x.to_string();
    match cmd {
        "parse" => {
            let a = parse_args(args, &[], 1)?;
            let body = read_text(a.pos.first().ok_or("sub file required")?)?;
            let (fmt, r) = parse_any(&body).map_err(e)?;
            let _ = writeln!(err, "format: {fmt:?}");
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
                let _ = writeln!(err, "warn: {w}");
            }
            if r.nodes.is_empty() {
                return Err("no supported nodes in subscription".into());
            }
        }
        "gen" => {
            let a = parse_args(args, &["-o", "--core", "--rules", "--cf-ips", "--cf", "--store", "--fake-pin"], 1)?;
            let core = CoreVersion::parse(a.flags.get("core").map(String::as_str).unwrap_or(PINNED_SING_BOX_VERSION))
                .ok_or("bad --core version")?;
            let rules = a.flags.get("rules").cloned().unwrap_or_else(|| "rules".into());
            let sel = cf_selection(a.flags.get("cf").map(String::as_str))?;
            let cf_ips = a.flags.get("cf-ips").map(|list| ips(list)).transpose()?.unwrap_or_default();
            let fake_pin = a.flags.get("fake-pin").map(|ip| ip.parse().map_err(|_| "bad --fake-pin ip")).transpose()?;
            check_output(&a)?;
            let body = read_text(a.pos.first().ok_or("sub file required")?)?;
            let (_, r) = parse_any(&body).map_err(e)?;
            for w in &r.warnings {
                let _ = writeln!(err, "warn: {w}");
            }
            if r.nodes.is_empty() {
                return Err("no supported nodes in subscription".into());
            }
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
                let _ = writeln!(err, "warn: {w}");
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
            let _ = writeln!(err, "{} node outbounds", g.node_tags.len());
        }
        "fetch" => {
            let a = parse_args(args, &["--store", "-o"], 0)?;
            check_output(&a)?;
            let url = store(&a)?.get(keys::SUBSCRIPTION_URL).map_err(e)?.ok_or("subscription_url not in store")?;
            let body = fetch(&url).map_err(e)?.body;
            if body.trim().is_empty() {
                return Err("empty subscription response".into());
            }
            match a.flags.get("o") {
                Some(p) => std::fs::write(p, body).map_err(|x| x.to_string())?,
                None => out.write_all(body.as_bytes()).map_err(output_error)?,
            }
        }
        "speedtest" => {
            let a = parse_args(args, &["--samples", "--top", "--ranges"], 0)?;
            let mut o = SpeedtestOptions::default();
            if let Some(s) = a.flags.get("samples") {
                // Sampling distinct IPv4 addresses cannot use a count beyond the IPv4 space.
                o.samples = s.parse::<u32>().ok().filter(|n| *n > 0).ok_or("bad --samples")? as usize;
            }
            if let Some(s) = a.flags.get("top") {
                o.top = s.parse::<u32>().ok().filter(|n| *n > 0).ok_or("bad --top")? as usize;
            }
            let ranges = match a.flags.get("ranges") {
                Some(p) => cfip::parse_ranges(&read_text(p)?).map_err(e)?,
                None => cfip::bundled_ranges(),
            };
            for r in cfip::speedtest(&ranges, &o) {
                let mbps = r.download_bps.map(|b| format!("{:.1} Mbit/s", b as f64 * 8.0 / 1e6)).unwrap_or("-".into());
                writeln!(out, "{:<16} {:>8.2} ms  {}", r.ip, r.latency_us as f64 / 1000.0, mbps)
                    .map_err(output_error)?;
            }
        }
        "upload" => {
            let a = parse_args(args, &["--base", "--ips", "--store"], 0)?;
            let base = a.flags.get("base").ok_or("--base required")?;
            let list = ips(a.flags.get("ips").ok_or("--ips required")?)?;
            let key = store(&a)?.get(keys::UPLOAD_KEY).map_err(e)?.ok_or("upload_key not in store")?;
            ofvpn_core::upload::upload(base, &key, &list, &cfip::bundled_ranges()).map_err(e)?;
            writeln!(out, "uploaded {} ips", list.len()).map_err(output_error)?;
        }
        "set-secret" => {
            let a = parse_args(args, &["--store"], 1)?;
            let k = a.pos.first().ok_or("key required")?;
            if k.trim() != k || k.contains(char::is_control) {
                return Err("invalid store key".into());
            }
            let store = store(&a)?;
            let mut v = String::new();
            input.read_line(&mut v).map_err(|x| format!("reading stdin: {x}"))?;
            let v = v.strip_suffix("\r\n").or_else(|| v.strip_suffix('\n')).unwrap_or(&v);
            if v.contains('\0') {
                return Err("invalid value on stdin".into());
            }
            if v.trim().is_empty() {
                return Err("no value on stdin".into());
            }
            store.set(k, &Secret::new(v)).map_err(e)?;
            writeln!(out, "stored {k}").map_err(output_error)?;
        }
        "help" | "-h" | "--help" => {
            parse_args(args, &[], 0)?;
            writeln!(out, "{USAGE}").map_err(output_error)?;
        }
        _ => return Err(format!("unknown command {}\n{USAGE}", cmd.escape_default())),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invoke(args: &[&str], mut input: &[u8]) -> (ExitCode, String, String) {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let args = args.iter().map(std::ffi::OsString::from);
        let code = cli(args, &mut input, &mut out, &mut err);
        (code, String::from_utf8(out).unwrap(), String::from_utf8(err).unwrap())
    }

    #[test]
    fn help_has_clean_stdout_and_rejects_extra_arguments() {
        let (status, out, err) = invoke(&["--help"], b"");
        assert_eq!(status, ExitCode::SUCCESS);
        assert_eq!(out.trim(), USAGE);
        assert!(err.is_empty());
        for args in [&["help", "extra"], &["-h", "--bad"], &["parse", " "]] {
            let (status, out, err) = invoke(args, b"");
            assert_eq!(status, ExitCode::FAILURE);
            assert!(out.is_empty() && err.starts_with("error: "));
        }
    }

    #[test]
    fn invalid_options_are_rejected_before_file_or_store_access() {
        for (args, expected) in [
            ("gen missing -o first -o second", "duplicate option -o"),
            ("fetch --store first --store second", "duplicate option --store"),
            ("gen missing --cf first,,second", "empty name"),
            ("gen missing --cf last,", "empty name"),
            ("gen missing --fake-pin test-host", "--fake-pin"),
            ("gen missing --core bad", "--core"),
            ("upload --base sample-url --ips 127.0.0.1,", "empty ip"),
            ("speedtest --ranges missing --top 4294967296", "--top"),
            ("speedtest --ranges missing --samples 0", "--samples"),
        ] {
            let (status, out, err) = invoke(&args.split_whitespace().collect::<Vec<_>>(), b"");
            assert_eq!(status, ExitCode::FAILURE, "{args}");
            assert!(out.is_empty() && err.contains(expected), "{args}: {err}");
        }
        let CfSelection::Only(names) = cf_selection(Some(" demo name, other ")).unwrap() else {
            panic!("expected named selection");
        };
        assert_eq!(names, ["demo name", "other"]);
    }

    #[test]
    fn set_secret_preserves_spaces_and_never_echoes_or_replaces_on_invalid_input() {
        let path = std::env::temp_dir().join(format!("ofvpn cli store {}.json", std::process::id()));
        let args = ["set-secret", "--store", path.to_str().unwrap(), "demo-name"];
        let (status, out, err) = invoke(&args, b"  demo-value  \r\nignored\n");
        assert_eq!(status, ExitCode::SUCCESS, "{err}");
        assert_eq!(out, "stored demo-name\n");
        assert!(err.is_empty());
        let original = std::fs::read_to_string(&path).unwrap();
        assert!(original.contains("  demo-value  "));
        assert!(!original.contains("ignored"));
        for input in [b"".as_slice(), b"  \r\n", b"demo-value\0", b"demo-value\xff"] {
            let (status, out, err) = invoke(&args, input);
            assert_eq!(status, ExitCode::FAILURE);
            assert!(out.is_empty() && err.contains("stdin") && !err.contains("demo-value"));
            assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        }
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn output_cannot_replace_the_input_or_store_even_through_an_alias() {
        let dir = std::env::temp_dir().join(format!("ofvpn-cli-out-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("demo name");
        let alias = dir.join(".").join("demo name");
        let source = file.to_str().unwrap();
        let dest = alias.to_str().unwrap();
        let (status, _, err) = invoke(&["fetch", "--store", source, "-o", dest], b"");
        assert_eq!(status, ExitCode::FAILURE);
        assert!(err.contains("overwrite"));
        assert!(!file.exists());
        let (status, _, err) = invoke(&["fetch", "--store", source, "-o", dir.to_str().unwrap()], b"");
        assert_eq!(status, ExitCode::FAILURE);
        assert!(err.contains("directory"));
        std::fs::write(&file, "demo-value").unwrap();
        let (status, _, err) = invoke(&["gen", "-o", dest, source], b"");
        assert_eq!(status, ExitCode::FAILURE);
        assert!(err.contains("overwrite"));
        #[cfg(unix)]
        {
            let hard = dir.join("alias");
            std::fs::hard_link(&file, &hard).unwrap();
            let (_, _, err) = invoke(&["gen", source, "-o", hard.to_str().unwrap()], b"");
            assert!(err.contains("overwrite"));
        }
        assert_eq!(std::fs::read(&file).unwrap(), b"demo-value");
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn stdout_flush_failure_changes_the_exit_code() {
        struct BrokenFlush;
        impl Write for BrokenFlush {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                Ok(bytes.len().min(2))
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
        }
        let mut err = Vec::new();
        let code = cli(["help".into()].into_iter(), &mut std::io::empty(), &mut BrokenFlush, &mut err);
        assert_eq!(code, ExitCode::FAILURE);
        assert!(String::from_utf8(err).unwrap().contains("writing stdout"));
    }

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
            let error = run(&args, &mut std::io::empty(), &mut Vec::new(), &mut Vec::new()).unwrap_err();
            assert!(error.contains(flag), "{args:?}");
        }
    }
}
