use ofvpn_core::ipc::{self, Request, Response};
use std::process::Command;

fn prepare(args: &[String], lookup: impl FnOnce(&str) -> Option<u16>) -> Result<Command, String> {
    let [id, sep, program, tail @ ..] = args else {
        return Err("usage: ofvpn-run <id> -- <program> [args...]".into());
    };
    if !ofvpn_core::cage::valid_id(id) || sep != "--" || program.trim().is_empty() {
        return Err("invalid CLI arguments; use ofvpn-run <id> -- <program> [args...]".into());
    }
    let port = lookup(id).filter(|p| *p != 0).ok_or("no verified CLI session")?;
    let proxy = format!("http://127.0.0.1:{port}");
    let mut cmd = Command::new(program);
    cmd.args(tail);
    for name in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
        cmd.env(name, &proxy);
    }
    for name in ["NO_PROXY", "no_proxy"] {
        cmd.env(name, "localhost,127.0.0.1,::1");
    }
    Ok(cmd)
}

pub fn run(args: &[String]) -> Result<i32, String> {
    let mut cmd = prepare(args, |id| match ipc::call(&Request::CagePort { id: id.into() }) {
        Ok(Response::CagePort { port }) => Some(port),
        _ => None,
    })?;
    cmd.status().map(|s| s.code().unwrap_or(1)).map_err(|e| format!("cannot start program ({})", e.kind()))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cage_runner_requires_live_port_and_passes_literal_args() {
        let args = ["example", "--", "mytool", "two words", "&"].map(String::from);
        assert!(prepare(&args, |_| None).is_err());
        let cmd = prepare(&args, |id| (id == "example").then_some(24001)).unwrap();
        assert_eq!(cmd.get_args().collect::<Vec<_>>(), ["two words", "&"]);
        assert!(cmd.get_envs().any(|(k, v)| k.eq_ignore_ascii_case(std::ffi::OsStr::new("HTTPS_PROXY"))
            && v == Some("http://127.0.0.1:24001".as_ref())));
        let disk = ["example", "--config", "stale.json", "--", "mytool"].map(String::from);
        assert!(prepare(&disk, |_| panic!("must not read the disk port")).is_err());
    }
}
