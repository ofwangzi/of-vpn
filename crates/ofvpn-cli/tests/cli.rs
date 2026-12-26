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
