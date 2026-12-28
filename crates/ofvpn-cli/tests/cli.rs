use std::process::Command;

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_ofvpn"))
}

#[test]
fn help_succeeds_but_an_unknown_command_fails() {
    for args in [vec![], vec!["help"], vec!["-h"], vec!["--help"]] {
        let output = cli().args(args).output().unwrap();
        assert!(output.status.success());
        assert!(!output.stdout.is_empty());
    }
    let output = cli().arg("geen").output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("unknown command"));
}

#[test]
fn set_secret_does_not_write_on_eof() {
    let dir = std::env::temp_dir().join(format!("ofvpn-cli-eof-{}", std::process::id()));
    let path = dir.join("store.json");
    // Command::output closes stdin, as when a pipeline produces no input.
    let output = cli().args(["set-secret", "--store"]).arg(&path).arg("example").output().unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("stdin"));
    assert!(!path.exists());
}

#[cfg(unix)]
#[test]
fn non_utf8_argument_is_a_usage_error() {
    use std::os::unix::ffi::OsStrExt;
    let result = cli().arg(std::ffi::OsStr::from_bytes(&[0xff])).output().unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("error: argument is not valid UTF-8"));
}

#[test]
fn closed_output_pipe_is_reported_without_panicking() {
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let result = cli().arg("--help").stdout(writer).output().unwrap();
    assert_eq!(result.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&result.stderr).contains("writing stdout"));
}

#[test]
fn parse_requires_a_node_and_formats_ipv6() {
    let file = std::env::temp_dir().join(format!("ofvpn-parse-{}", std::process::id()));
    for body in ["", "trojan://bad"] {
        std::fs::write(&file, body).unwrap();
        let result = cli().arg("parse").arg(&file).output().unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&result.stderr).contains("no supported nodes"));
    }
    std::fs::write(&file, "trojan://bad\ntrojan://sample-pw@[::1]:443#demo").unwrap();
    let result = cli().arg("parse").arg(&file).output().unwrap();
    std::fs::remove_file(file).unwrap();
    assert!(result.status.success());
    assert!(String::from_utf8_lossy(&result.stdout).contains("[::1]:443"));
    assert!(String::from_utf8_lossy(&result.stderr).contains("warn:"));
}

#[test]
fn blank_input_does_not_store_an_empty_secret() {
    use std::io::Write;
    let path = std::env::temp_dir().join(format!("ofvpn-blank-{}", std::process::id()));
    for key in [" ", "demo"] {
        let mut child = cli()
            .args(["set-secret", "--store"])
            .arg(&path)
            .arg(key)
            .stdin(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        if key == "demo" {
            child.stdin.take().unwrap().write_all(b"  \n").unwrap();
        }
        let result = child.wait_with_output().unwrap();
        assert_eq!(result.status.code(), Some(1));
        let message = String::from_utf8_lossy(&result.stderr);
        assert!(message.contains(if key == "demo" { "stdin" } else { "empty argument" }));
        assert!(!path.exists());
    }
}

#[test]
fn gen_reports_skipped_lines_before_failing_without_a_store_write() {
    let file = std::env::temp_dir().join(format!("ofvpn-skipped-{}", std::process::id()));
    let store = file.with_extension("json");
    std::fs::write(&file, "tuic://demo-id:sample-pw@test-host:443").unwrap();
    let result = cli().arg("gen").arg(&file).arg("--store").arg(&store).output().unwrap();
    std::fs::remove_file(file).unwrap();
    assert_eq!(result.status.code(), Some(1));
    let err = String::from_utf8_lossy(&result.stderr);
    assert!(err.contains("warn: line 1") && err.contains("tuic id") && !err.contains("sample-pw"));
    assert!(!store.exists());
}

#[test]
fn malformed_ips_do_not_initialize_the_store() {
    let file = std::env::temp_dir().join(format!("ofvpn-gen-{}", std::process::id()));
    let store = file.with_extension("json");
    std::fs::write(&file, "trojan://sample-pw@test-host:443#demo").unwrap();
    for (flag, value, error) in [
        ("--cf-ips", ",", "empty ip"),
        ("--cf-ips", "127.0.0.1,", "empty ip"),
        ("--cf-ips", " ", "requires a value"),
        ("--fake-pin", "bad", "bad --fake-pin"),
    ] {
        let result = cli().arg("gen").arg(&file).arg("--store").arg(&store).args([flag, value]).output().unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&result.stderr).contains(error));
        assert!(!store.exists());
    }
    std::fs::remove_file(file).unwrap();
}

#[test]
fn speedtest_rejects_invalid_counts_before_sampling() {
    for (flag, count) in [("--samples", "0"), ("--samples", "4294967297"), ("--top", "0")] {
        let result = cli().args(["speedtest", flag, count]).output().unwrap();
        assert_eq!(result.status.code(), Some(1));
        assert!(String::from_utf8_lossy(&result.stderr).contains(&format!("bad {flag}")));
    }
}
